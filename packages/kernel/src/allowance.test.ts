import { readFileSync } from 'node:fs'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { expect, it } from 'vitest'
import { spend, spentIn, type Allowance } from './allowance.js'

interface Case extends Allowance { readonly name: string; readonly row: string | null; readonly at: number; readonly units: number; readonly then?: { readonly row: string | null; readonly free: number; readonly left: number; readonly again: number } }
const { cases } = JSON.parse(readFileSync(new URL('../vectors/allowance-v1.json', import.meta.url), 'utf8')) as { readonly cases: readonly Case[] }

it.each(cases.map(c => [c.name, c] as const))('vectors: %s', (_, c) => {
  const run = () => spend(c.row === null ? null : hexToBytes(c.row), c.at, c.units, c)
  if (c.then === undefined) { expect(run).toThrow('ALLOWANCE_INVALID'); return }
  const { row, ...spent } = run()
  expect({ ...spent, row: row === null ? null : bytesToHex(row) }).toEqual(c.then)
  // What it says beside the row follows from a plain count
  const window = Math.floor(c.at / c.windowMs), number = (from: number) => c.row === null ? 0 : Number(new DataView(hexToBytes(c.row).buffer).getBigUint64(from, true))
  const used = c.row !== null && number(0) === window ? number(8) : 0, free = Math.min(c.units, Math.max(0, c.most - used))
  expect(spent).toEqual({ free, left: Math.max(0, c.most - used) - free, again: (window + 1) * c.windowMs })
})

it('gives in each window what is free there, and a row says something only in its own', () => {
  const limit = { windowMs: 1_000, most: 3 }, free: number[] = []
  let row: Uint8Array | null = null
  for (const at of [0, 1, 2, 3, 999, 1_000, 1_001, 5_000]) { const spent = spend(row, at, 1, limit); free.push(spent.free); row = spent.row }
  expect(free).toEqual([1, 1, 1, 0, 0, 1, 1, 1])
  expect([4_999, 5_000, 5_999, 6_000].map(at => spentIn(row!, at, 1_000))).toEqual([false, true, true, false])
  expect(() => spend(new Uint8Array(15), 0, 1, limit)).toThrow('ALLOWANCE_INVALID: the row')
})
