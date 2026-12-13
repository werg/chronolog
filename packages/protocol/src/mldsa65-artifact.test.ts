import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

describe('mldsa65.wasm artifact', () => {
  it('matches the Rust sources it was built from, and the embedded copy matches it (tools/build-mldsa-wasm.mjs --check)', () => {
    const script = fileURLToPath(new URL('../../../tools/build-mldsa-wasm.mjs', import.meta.url))
    const res = spawnSync(process.execPath, [script, '--check'], { encoding: 'utf8' })
    expect(res.stderr).toBe('')
    expect(res.status).toBe(0)
  })
})
