/** A member's word on the key of an SP1 build: whoever wrote the entry said it, and it says one thing (docs/WASI_PROCESS_PROOFS.md). No proof is needed for any of this. */
import { bytesToHex, principalIdSync } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { claimNote, claimsIn } from '@chronolog/derivations'
import { casRef } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { entryBy } from '../../kernel/src/entry.fixture.js'
import { DerivationClaimIndex } from './derivation-table.js'
import { isTrustedSp1Build, WASI_SP1_VK_FORMAT, wasiSp1BuildDrvRef, wasiSp1VkNote, wasiSp1VkWord, type WasiProcessSp1Build } from './wasi-process-proof.js'

interface Member { readonly seed: Uint8Array; readonly id: string }
const hex = (byte: string) => byte.repeat(32)
const build: WasiProcessSp1Build = {
  format: 'chronolog-wasi-sp1-build/v1', modules: [casRef(hex('11'))], maxMemoryBytes: 1 << 24, compiler: 'a compiler', baseHost: `sha256:${hex('22')}`, vkHash: hex('33'),
}
const [ann, bob] = [1, 2].map(fill => {
  const seed = new Uint8Array(32).fill(fill)
  return { seed, id: bytesToHex(principalIdSync(mldsa65PublicKeyFromSeedSync(seed))) }
}) as [Member, Member]
const said = (who: Member, ...notes: ReturnType<typeof wasiSp1VkNote>[]) => entryBy(who.seed, 1000, { notes })

describe('words on SP1 builds', () => {
  it('are of whoever wrote the entry, and enough different ones make a build trusted', () => {
    const index = new DerivationClaimIndex()
    index.ingest(said(ann, wasiSp1VkNote(build), wasiSp1VkNote(build)), 'public')
    const own = index.vkWords('public'), both = new Set([ann.id, bob.id])
    expect(own).toEqual([{ signerHex: ann.id, sp1: build }])
    expect(isTrustedSp1Build(build, { vkWords: own, trustedVkSigners: both })).toBe(true)
    expect(isTrustedSp1Build(build, { vkWords: own, trustedVkSigners: new Set([bob.id]) })).toBe(false)
    expect(isTrustedSp1Build(build, { vkWords: own })).toBe(false)
    expect(isTrustedSp1Build({ ...build, maxMemoryBytes: 1 << 25 }, { vkWords: own, trustedVkSigners: '*' })).toBe(false)
    // The same person twice is one word, in one entry or in two
    expect(isTrustedSp1Build(build, { vkWords: [...own, ...own], trustedVkSigners: both, vkThreshold: 2 })).toBe(false)
    index.ingest(said(bob, wasiSp1VkNote(build)), 'a group')
    expect(index.vkWords('public')).toHaveLength(1)
    expect(isTrustedSp1Build(build, { vkWords: index.vkWords('a group'), trustedVkSigners: both, vkThreshold: 2 })).toBe(true)
    expect(index.vkWords('a group', c => c.signerHex === bob.id)).toEqual([{ signerHex: bob.id, sp1: build }])
    // They are no claims about a run
    expect(index.claims(hex('33'))).toEqual([])
  })

  it('say nothing if the claim names another key or build than the one inside', () => {
    const note = (change: { readonly derivationHash?: string; readonly outputRoot?: string; readonly sp1?: unknown }) => said(ann, claimNote({
      kind: 'build', runtime: WASI_SP1_VK_FORMAT, derivationHash: change.derivationHash ?? wasiSp1BuildDrvRef(build), outputRoot: change.outputRoot ?? casRef(build.vkHash),
      context: { sp1: change.sp1 ?? build },
    }))
    expect(claimsIn(note({})).map(wasiSp1VkWord)).toEqual([{ signerHex: ann.id, sp1: build }])
    for (const change of [{ derivationHash: hex('44') }, { outputRoot: casRef(hex('44')) }, { sp1: { ...build, vkHash: hex('44') } }, { sp1: { ...build, modules: [] } }, { sp1: 'none' }]) {
      const index = new DerivationClaimIndex()
      index.ingest(note(change), 'public')
      expect(index.vkWords('public'), JSON.stringify(change)).toEqual([])
    }
    expect(() => wasiSp1VkNote({ ...build, vkHash: 'none' })).toThrow('WASI_PROCESS_JET_MISMATCH')
  })
})
