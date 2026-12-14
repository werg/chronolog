import { build } from 'esbuild'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { MLDSA65_WASM_BASE64 } from './mldsa65-wasm.js'
import type * as Primitives from './primitives.js'

const primitives = fileURLToPath(new URL('./primitives.ts', import.meta.url))
const bundle = async (contents: string): Promise<string> => {
  const result = await build({
    stdin: { contents, resolveDir: fileURLToPath(new URL('.', import.meta.url)), loader: 'ts' },
    bundle: true, format: 'esm', platform: 'browser', minify: true, write: false,
  })
  return result.outputFiles[0]!.text
}

describe('the embedded ML-DSA-65 module in bundles', () => {
  // The base64 copy is 155 KB: a tab or page bundle that only checks key shapes must not carry it
  const marker = MLDSA65_WASM_BASE64.slice(0, 64)

  it('is dropped from a bundle that never signs or verifies', async () => {
    const text = await bundle(`import { isSigningPublicKeyHex } from ${JSON.stringify(primitives)}\nconsole.log(isSigningPublicKeyHex('00'))`)
    expect(text).not.toContain(marker)
    expect(text.length).toBeLessThan(20_000)
  })

  it('stays in a bundle that verifies, and that bundle still verifies', async () => {
    const text = await bundle(`export { generateSigningKeyPair, signMLDSA65, verifyMLDSA65 } from ${JSON.stringify(primitives)}`)
    expect(text).toContain(marker)
    const api = await import(`data:text/javascript;base64,${Buffer.from(text).toString('base64')}`) as typeof Primitives
    const message = new TextEncoder().encode('a bundle that keeps the module')
    const pair = await api.generateSigningKeyPair()
    expect(await api.verifyMLDSA65(pair.publicKeyBytes, message, await api.signMLDSA65(pair.privateKey, message))).toBe(true)
  })
})
