import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  CHRONOLOG_PROTOCOL,
  CHRONOLOG_RUNTIME_INFO,
  CHRONOLOG_VERSION,
  checkRuntimeManifestCompatibility,
  compareSemver,
  DEFAULT_RUNTIME_MANIFEST,
  isValidSemver,
  parseSemver,
  protocolMismatch,
} from './index.js'

describe('version and runtime compatibility', () => {
  it('matches root package.json version and exposes runtime info', () => {
    const rootPkg = JSON.parse(readFileSync(resolve(import.meta.dirname, '../../../package.json'), 'utf8')) as { version: string }
    expect(isValidSemver(CHRONOLOG_VERSION)).toBe(true)
    expect(CHRONOLOG_VERSION).toBe(rootPkg.version)
    expect(CHRONOLOG_RUNTIME_INFO.version).toBe(CHRONOLOG_VERSION)
    expect(CHRONOLOG_RUNTIME_INFO.protocol).toBe(CHRONOLOG_PROTOCOL)
    expect(CHRONOLOG_RUNTIME_INFO.runtime).toEqual(DEFAULT_RUNTIME_MANIFEST)
  })

  it('takes its own protocol number and refuses everything else', () => {
    expect(protocolMismatch(String(CHRONOLOG_PROTOCOL))).toBeNull()
    for (const value of [null, '', String(CHRONOLOG_PROTOCOL + 1), String(CHRONOLOG_PROTOCOL - 1), `0${CHRONOLOG_PROTOCOL}`, `${CHRONOLOG_PROTOCOL}.0`, ` ${CHRONOLOG_PROTOCOL}`, 'x'.repeat(5000)]) {
      const refused = protocolMismatch(value)
      expect(refused?.code).toBe('PROTOCOL_MISMATCH')
      expect(refused?.message).toMatch(/^PROTOCOL_MISMATCH: this build speaks protocol \d+ and no other$/u)
    }
  })

  it('validates and compares SemVer 2.0.0 strings', () => {
    expect(isValidSemver('0.1.0')).toBe(true)
    expect(isValidSemver('1.2.3-alpha.1+build.42')).toBe(true)
    expect(isValidSemver('01.0.0')).toBe(false)
    expect(isValidSemver('1.2')).toBe(false)
    expect(isValidSemver('v1.2.3')).toBe(false)
    expect(isValidSemver('')).toBe(false)
    expect(isValidSemver('1.2.3-' + 'a'.repeat(70))).toBe(false)

    expect(parseSemver('2.4.9-rc.2+meta')).toEqual({
      major: 2,
      minor: 4,
      patch: 9,
      prerelease: ['rc', 2],
      build: 'meta',
    })

    expect(compareSemver('0.1.0', '0.1.0')).toBe(0)
    expect(compareSemver('0.1.0+abc', '0.1.0+def')).toBe(0)
    expect(compareSemver('0.1.0-alpha.1', '0.1.0')).toBe(-1)
    expect(compareSemver('0.1.0-alpha.2', '0.1.0-alpha.10')).toBe(-1)
    expect(compareSemver('0.1.0-1', '0.1.0-alpha')).toBe(-1)
    expect(compareSemver('0.1.0-alpha', '0.1.0-alpha.1')).toBe(-1)
    expect(compareSemver('0.2.0', '0.1.9')).toBe(1)
    expect(compareSemver('1.0.0', '0.99.99')).toBe(1)
    expect(isValidSemver('9007199254740993.0.0')).toBe(true)
    expect(parseSemver('9007199254740993.0.0')?.major).toBe(9007199254740993n)
    expect(compareSemver('9007199254740993.0.0', '9007199254740992.0.0')).toBe(1)
    expect(compareSemver('1.0.0-9007199254740993', '1.0.0-9007199254740992')).toBe(1)
    expect(compareSemver('1.0.0-9007199254740993', '1.0.0-alpha')).toBe(-1)
  })

  it('checks reducer runtime manifest compatibility strictly', () => {
    expect(checkRuntimeManifestCompatibility(DEFAULT_RUNTIME_MANIFEST)).toEqual({ ok: true })
    expect(checkRuntimeManifestCompatibility({ js: DEFAULT_RUNTIME_MANIFEST.js, builtins: {} })).toEqual({ ok: true })
    expect(checkRuntimeManifestCompatibility({
      js: DEFAULT_RUNTIME_MANIFEST.js,
      builtins: { 'chronolog:crypto': DEFAULT_RUNTIME_MANIFEST.builtins['chronolog:crypto']! },
    })).toEqual({ ok: true })

    const badJs = checkRuntimeManifestCompatibility({ js: 'quickjs-ng@99.0.0', builtins: {} })
    expect(badJs.ok).toBe(false)

    const badBuiltinVersion = checkRuntimeManifestCompatibility({
      js: DEFAULT_RUNTIME_MANIFEST.js,
      builtins: { 'chronolog:crypto': 'crypto@99' },
    })
    expect(badBuiltinVersion.ok).toBe(false)

    const unknownBuiltin = checkRuntimeManifestCompatibility({
      js: DEFAULT_RUNTIME_MANIFEST.js,
      builtins: { 'chronolog:future': 'future@1' },
    })
    expect(unknownBuiltin.ok).toBe(false)
  })
})
