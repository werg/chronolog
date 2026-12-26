import { createHash } from 'node:crypto'
import { openWasiProcessFields, parseWasiProcessSealedJournal, readWasiProcessOpenings, WASI_PROCESS_SEALED_FIELDS, wasiProcessSealedJournal, type WasiProcessSealedField } from '@chronolog/materializer'
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'

/** `H(d, x)` as docs/WASI_PROCESS_PROOFS.md writes it, apart from the implementation. */
const h = (domain: string, ...parts: (Uint8Array | string)[]): Buffer => {
  const name = Buffer.from(domain), length = Buffer.alloc(4)
  length.writeUInt32BE(name.length)
  return parts.reduce((hash, part) => hash.update(part), createHash('sha256').update(length).update(name).update(Buffer.from([0]))).digest()
}
const bytes = (n: number) => fc.uint8Array({ minLength: n, maxLength: n })
const salt = bytes(32).filter(s => s.some(b => b !== 0))
const values = fc.tuple(...WASI_PROCESS_SEALED_FIELDS.map(() => fc.uint8Array({ maxLength: 40 })))
  .map(list => Object.fromEntries(WASI_PROCESS_SEALED_FIELDS.map((f, i) => [f, list[i]!])) as Record<WasiProcessSealedField, Uint8Array>)

describe('sealed journals', () => {
  it('commit each field as the document says, and open to the picked values and no others', () => {
    fc.assert(fc.property(salt, bytes(32), values, fc.subarray([...WASI_PROCESS_SEALED_FIELDS]), (s, purpose, v, picked) => {
      const statement = parseWasiProcessSealedJournal(wasiProcessSealedJournal(s, purpose, v))
      for (const f of WASI_PROCESS_SEALED_FIELDS) expect(statement.sealed[f]).toBe(h('chronolog-wasi-seal/v1', h('chronolog-wasi-seal-key/v1', s, f), v[f]).toString('hex'))
      expect(readWasiProcessOpenings(statement, openWasiProcessFields(s, v, picked))).toEqual(Object.fromEntries(picked.map(f => [f, v[f]])))
    }))
  })

  it('open to no other value, under no other key and for no other field', () => {
    fc.assert(fc.property(salt, values, fc.constantFrom(...WASI_PROCESS_SEALED_FIELDS), fc.constantFrom(...WASI_PROCESS_SEALED_FIELDS), fc.nat(255), fc.nat(31), (s, v, f, other, bit, at) => {
      const statement = parseWasiProcessSealedJournal(wasiProcessSealedJournal(s, new Uint8Array(32), v)), [opening] = openWasiProcessFields(s, v, [f])
      const key = Buffer.from(opening!.key, 'hex')
      key[at] = key[at]! ^ (bit || 1)
      const refuse = (change: object) => expect(() => readWasiProcessOpenings(statement, [{ ...opening!, ...change }])).toThrow('WASI_PROCESS_OPENING_MISMATCH')
      refuse({ key: key.toString('hex') })
      refuse({ valueBase64: Buffer.concat([v[f], Buffer.from([bit])]).toString('base64') })
      if (other !== f) refuse({ field: other })
    }))
  })
})
