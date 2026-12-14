import { describe, expect, it } from 'vitest'
import { buildKey, type BuildSpec } from '@chronolog/peer-session/kernel'

const spec: BuildSpec = {
  format: 'chronolog-build/wasm-continuation/v1',
  source: 'ab'.repeat(32),
  profile: { compiler: 'test', level: 2 },
  limits: { stackBytes: 65536 },
}

describe('buildKey from the kernel entry', () => {
  it('names the same build with the same key, whatever the order of its fields', () => {
    const key = buildKey(spec)
    expect(key).toMatch(/^[0-9a-f]{64}$/u)
    expect(buildKey({ limits: { stackBytes: 65536 }, profile: { level: 2, compiler: 'test' }, source: spec.source, format: spec.format })).toBe(key)
    expect(buildKey({ ...spec, limits: { stackBytes: 131072 } })).not.toBe(key)
  })

  it('refuses a spec that is not a build', () => {
    expect(() => buildKey({ ...spec, format: 'other/v1' })).toThrow('BUILD_FORMAT_INVALID')
    expect(() => buildKey({ ...spec, source: 'not-a-hash' })).toThrow('BUILD_SOURCE_INVALID')
  })
})
