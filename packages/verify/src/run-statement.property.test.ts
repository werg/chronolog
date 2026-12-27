import { createHash } from 'node:crypto'
import { handOverRun, openRun, RUN_FIELDS, type RunField, runKey, stateRun, takeRun } from '@chronolog/canonical'
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'

const bytes = (n: number) => fc.uint8Array({ minLength: n, maxLength: n })
const values = fc.tuple(...RUN_FIELDS.map(() => fc.uint8Array({ maxLength: 40 }))).map(list => Object.fromEntries(RUN_FIELDS.map((f, i) => [f, list[i]!])) as Record<RunField, Uint8Array>)
const shown = (salt: Uint8Array, v: Record<RunField, Uint8Array>, picked: readonly RunField[]) => Object.fromEntries(picked.map(f => [f, { key: runKey(salt, f), bytes: v[f] }]))

describe('runs that are handed over', () => {
  it('open the picked fields and no others, and say nothing of what stays closed', () => {
    fc.assert(fc.property(bytes(32), values, fc.subarray([...RUN_FIELDS]), (salt, v, picked) => {
      const { leaves, run } = stateRun(salt, v), all = handOverRun(leaves, shown(salt, v, picked)), read = takeRun(all)!
      expect(Buffer.from(read.run)).toEqual(Buffer.from(run))
      expect(Object.keys(read.open).sort()).toEqual([...picked].sort())
      for (const f of picked) expect(Buffer.from(read.open[f]!.bytes)).toEqual(Buffer.from(v[f]))
      // Whoever has it can't try values for a closed field: they would need its key, which comes from the salt
      if (salt.some(b => b !== 0)) for (const f of RUN_FIELDS.filter(f => !picked.includes(f))) expect(Buffer.from(all).includes(Buffer.from(runKey(salt, f)))).toBe(false)
    }))
  })

  it('open to no other value, under no other key and for no other field', () => {
    fc.assert(fc.property(bytes(32), values, fc.constantFrom(...RUN_FIELDS), fc.constantFrom(...RUN_FIELDS), fc.nat(255), fc.nat(31), (salt, v, f, other, bit, at) => {
      const { leaves, run } = stateRun(salt, v), key = runKey(salt, f), open = (field: RunField, o: { key?: Uint8Array; bytes?: Uint8Array }) => openRun(run, leaves, { [field]: { key, bytes: v[f], ...o } })
      expect(open(f, {})).toEqual({ [f]: v[f] })
      expect(open(f, { key: key.with(at, key[at]! ^ (bit || 1)) })).toBeNull()
      expect(open(f, { bytes: Uint8Array.of(...v[f], bit) })).toBeNull()
      if (other !== f) expect(open(other, {})).toBeNull()
    }))
  })

  it('have a name that no other fields have', () => {
    fc.assert(fc.property(bytes(32), values, values, (salt, a, b) => {
      const same = RUN_FIELDS.every(f => Buffer.from(a[f]).equals(Buffer.from(b[f]))), name = (v: typeof a) => createHash('sha256').update(stateRun(salt, v).run).digest('hex')
      expect(name(a) === name(b)).toBe(same)
    }))
  })
})
