import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { expect, it } from 'vitest'

it('ships the modules that rust/core builds, and the embedded copies match them (tools/build-tree-wasm.mjs --check)', () => {
  const script = fileURLToPath(new URL('../../../tools/build-tree-wasm.mjs', import.meta.url))
  const result = spawnSync(process.execPath, [script, '--check'], { encoding: 'utf8' })
  expect(result.stderr).toBe('')
  expect(result.status).toBe(0)
})
