import { readFileSync } from 'node:fs'
import { blake3 } from '@noble/hashes/blake3'
import { bytesToHex as hex, hexToBytes, utf8 } from '@chronolog/canonical'
import { decodeGenesis, decodeKernelCbor, encodeGenesis, genesisId, showGenesisPart, shownGenesisValue } from '@chronolog/kernel'
import { readGenesis } from '@chronolog/peer-session'
import { describe, expect, it } from 'vitest'

interface Shown { readonly place: number; readonly way: readonly string[]; readonly salt: string; readonly cbor: string }
interface Vectors {
  readonly good: readonly { readonly name: string; readonly id: string; readonly seed: string; readonly bytes: string; readonly parts: readonly (Shown & { readonly json: string })[] }[]
  readonly refused: readonly { readonly name: string; readonly bytes: string }[]
  readonly noLog: readonly { readonly name: string; readonly bytes: string }[]
  readonly shown: readonly (Shown & { readonly name: string; readonly holds: boolean; readonly id: string; readonly as: string })[]
}

/** The published vectors, computed here a second time from the text of docs/ENTRY_FORMAT.md alone, with a library's BLAKE3 and none of the kernel's own hashing. */
describe('vectors/genesis-v1.json', () => {
  const file = JSON.parse(readFileSync(new URL('../../kernel/vectors/genesis-v1.json', import.meta.url), 'utf8')) as Vectors
  const keyed = (use: string, ...bytes: Uint8Array[]) => blake3(Uint8Array.from(bytes.flatMap(b => [...b])), { key: blake3(utf8(`chronolog/entry/v2/${use}`)) })
  const leafOf = (salt: Uint8Array, cbor: string) => keyed('part', salt, blake3(hexToBytes(cbor)))
  const pair = (place: number, way: readonly string[], leaf: Uint8Array) =>
    way.reduce((digest, beside, up) => (place >> up & 1) === 1 ? keyed('inner', hexToBytes(beside), digest) : keyed('inner', digest, hexToBytes(beside)), leaf)

  it.each(file.good.map(v => [v.name, v] as const))('%s', (_, v) => {
    const seed = hexToBytes(v.seed), size = Math.max(4, 2 ** Math.ceil(Math.log2(v.parts.length)))
    let level = Array.from({ length: size }, (_, i) => {
      const salt = keyed('salt', seed, Uint8Array.of(i & 255, i >> 8, 0, 0), new Uint8Array(28)), part = v.parts[i]
      if (part !== undefined) expect(part.salt).toBe(hex(salt))
      return hex(part === undefined ? keyed('empty', salt, new Uint8Array(32)) : leafOf(salt, part.cbor))
    }).sort().map(hexToBytes)
    while (level.length > 1) level = level.flatMap((l, i) => i % 2 === 0 ? [keyed('inner', l, level[i + 1]!)] : [])
    expect(hex(keyed('genesis', level[0]!))).toBe(v.id)
    for (const part of v.parts) expect(hex(pair(part.place, part.way, leafOf(hexToBytes(part.salt), part.cbor)))).toBe(hex(level[0]!))
    // [seed, parts] in canonical CBOR, and nothing beside it
    const list = v.parts.length < 24 ? hex(Uint8Array.of(0x80 + v.parts.length)) : `98${v.parts.length.toString(16).padStart(2, '0')}`
    expect(v.bytes).toBe(`825820${v.seed}${list}${v.parts.map(p => p.cbor).join('')}`)
    expect(v.parts.map(p => (JSON.parse(p.json) as [string])[0]).slice(0, 17)).toEqual(['creator', 'account', 'created', 'rights', 'roles', 'interpreter', 'builtins', 'grants', 'signers', 'start', 'issuers', 'skew', 'rate', 'origin', 'settings', 'topic//', 'topic/authority'])

    const genesis = decodeGenesis(hexToBytes(v.bytes))
    expect(hex(genesisId(genesis))).toBe(v.id)
    expect(hex(encodeGenesis(genesis))).toBe(v.bytes)
    expect(genesis.parts.map(([name]) => showGenesisPart(genesis, name)!).map(s => [s.place, s.way.map(hex)])).toEqual(v.parts.map(p => [p.place, p.way]))
    expect(readGenesis(hexToBytes(v.bytes)).logId).toBe(v.id)
  })

  it('has another id where one field is another', () => {
    const [ordinary, , without] = file.good
    expect(without!.id).not.toBe(ordinary!.id)
    expect(without!.parts.filter((p, i) => p.cbor !== ordinary!.parts[i]!.cbor)).toHaveLength(1)
  })

  it.each(file.refused.map(v => [v.name, v.bytes] as const))('is none: %s', (_, bytes) => {
    expect(() => decodeGenesis(hexToBytes(bytes))).toThrow()
  })

  it.each(file.noLog.map(v => [v.name, v.bytes] as const))('is no log\'s: %s', (_, bytes) => {
    expect(() => readGenesis(hexToBytes(bytes))).toThrow('GENESIS_INVALID')
  })

  it.each(file.shown.map(v => [v.name, v] as const))('shown alone: %s', (_, v) => {
    const part = decodeKernelCbor(hexToBytes(v.cbor)) as [string, unknown]
    const leads = part[0] === v.as && hex(keyed('genesis', pair(v.place, v.way, leafOf(hexToBytes(v.salt), v.cbor)))) === v.id
    expect(leads).toBe(v.holds)
    const value = shownGenesisValue(hexToBytes(v.id), { part, salt: hexToBytes(v.salt), place: v.place, way: v.way.map(hexToBytes) }, v.as)
    expect(value).toEqual(v.holds ? part[1] : undefined)
  })
})
