import { execFile } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { describe, expect, it } from 'vitest'

// examples/admission-trace.json.gz is a signed fixture whose genesis pins the runtime builtins
// (chronolog:sqlite carries the sqlite-cas.wasm hash). Only package and browser CI replayed it,
// so a builtin rebuild left it stale without failing `pnpm test`. Replaying it here catches that.
// Fix a failure with `pnpm tsx examples/admission-trace.mjs --generate`.
describe('examples/admission-trace fixture', () => {
  it('replays under the current runtime', async () => {
    const script = fileURLToPath(new URL('../examples/admission-trace.mjs', import.meta.url))
    const { stdout } = await promisify(execFile)(process.execPath, ['--import', 'tsx', script], {
      cwd: fileURLToPath(new URL('..', import.meta.url)),
      maxBuffer: 16 * 1024 * 1024,
    })
    expect(stdout).toContain('open {"holder":"Bob"')
    expect(stdout).toContain('frontier {"holder":"Alice"')
  }, 300_000)
})
