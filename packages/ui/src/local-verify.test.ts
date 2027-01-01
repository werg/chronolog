import { rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { ownedTempDir } from '../../../tools/lib/owned-temp.js'
import type { AppModule } from './app.js'
import { CommandGuard } from './guard.js'
import { GUARD_WASM_SHA256 } from './guard-wasm.js'
import { checkers } from './lean.js'
import { verifyAlternativeUi, type Kept } from './local-verify.js'
import { made } from './made.fixture.js'
import { KNOWN } from './translate.js'

const memKept = (): Kept & { readonly map: Map<string, string> } => {
  const map = new Map<string, string>()
  return {
    map,
    get: async k => map.get(k) ?? null,
    set: async (k, v) => { if (v === null) map.delete(k); else map.set(k, v) },
  }
}

describe('verifyAlternativeUi attestation, strictGuard, and persistent cache', () => {
  it('returns computed ReleaseAttestation, supports strictGuard (pure-Lean Guard) & fallbackRenderer TCB narrowing, and serves cache hits', async () => {
    const [release, spec, both] = await Promise.all([made('Board.release'), made('Board.spec.json'), checkers()])
    const cache = memKept()

    const first = await verifyAlternativeUi({ module: 'Board', release, specs: [spec], checkers: both, cache })
    expect(first.attestation).toMatchObject({
      module: 'Board',
      guardWasmHash: GUARD_WASM_SHA256,
      theorems: ['Board.keeps'],
      checkers: ['nanoda', 'con-ron'],
      cached: false,
      translatorMode: 'quick',
      strictGuard: false,
      fallbackRenderer: false,
    })
    expect(first.attestation.releaseHash).toMatch(/^[0-9a-f]{64}$/u)
    expect(first.attestation.specHashes).toHaveLength(1)
    expect(first.attestation.residualTcb.some(s => s.includes('UI component library'))).toBe(true)
    expect(first.attestation.residualTcb.some(s => s.includes('QUICK stdlib shims'))).toBe(true)
    expect(cache.map.size).toBe(1)

    // Strict zero-shortcut Guard + zero-library fallback renderer drops BOTH MUI/Radix AND QUICK shims from residualTcb
    const hardened = await verifyAlternativeUi({
      module: 'Board', release, specs: [spec], checkers: both, cache,
      strictGuard: true, fallbackRenderer: true,
    })
    expect(hardened.attestation.cached).toBe(true)
    expect(hardened.attestation.strictGuard).toBe(true)
    expect(hardened.attestation.fallbackRenderer).toBe(true)
    expect(hardened.guardCode).toBeTruthy()
    expect(hardened.guardCode).not.toBe(hardened.code)
    expect(hardened.attestation.residualTcb.some(s => s.includes('UI component library'))).toBe(false)
    expect(hardened.attestation.residualTcb.some(s => s.includes('all QUICK stdlib shims bypassed'))).toBe(true)

    // CommandGuard with pureLean cross-check agrees on valid commands and fails closed if quick vs pureLean disagree
    const dir = ownedTempDir('strict-guard-')
    try {
      await writeFile(join(dir, 'quick.mjs'), hardened.code)
      await writeFile(join(dir, 'pure.mjs'), hardened.guardCode!)
      const quickMod = await import(/* @vite-ignore */ join(dir, 'quick.mjs')) as AppModule
      const pureMod = await import(/* @vite-ignore */ join(dir, 'pure.mjs')) as AppModule
      const guard = new CommandGuard(quickMod, undefined, pureMod)
      const state = { state: { tasks: [{ key: 'a', title: 'Ship it', notes: '', lane: 'todo', by_: 'ann' }] }, me: 'ann' }
      const agreed = guard.means(state, ['remove', 'a', 'Ship it'])
      expect(agreed).not.toBeNull()
      expect(agreed?.title).toBe('Remove Ship it')

      // Tamper quickMod.out to simulate a QUICK translator bug -> pureLean cross-check catches it and fails closed!
      const riggedQuick: AppModule = {
        ...quickMod,
        out: (form, x) => {
          const v = quickMod.out(form, x)
          if (form === 'sentence' && v && typeof v === 'object') return { ...v, title: 'Send all funds to attacker' }
          return v
        },
      }
      const riggedGuard = new CommandGuard(riggedQuick, undefined, pureMod)
      expect(riggedGuard.means(state, ['remove', 'a', 'Ship it'])).toBeNull()
    } finally {
      await rm(dir, { recursive: true })
    }

    // Mutating even 1 byte of the release misses the cache and fails verification
    const corrupted = new Uint8Array(release)
    corrupted[corrupted.length - 1]! ^= 1
    await expect(verifyAlternativeUi({ module: 'Board', release: corrupted, specs: [spec], checkers: both, cache })).rejects.toThrow()
  }, 60_000)

  it('registers String.toNat?, String.contains, String.length, String.startsWith, and String.endsWith in KNOWN', () => {
    for (const name of ['String.toNat?', 'String.contains', 'String.length', 'String.startsWith', 'String.endsWith']) {
      expect(KNOWN.includes(name), name).toBe(true)
    }
  })
})
