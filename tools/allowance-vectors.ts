/** Writes packages/kernel/vectors/allowance-v1.json: always the same bytes. packages/kernel/src/allowance.test.ts and rust/core/tree/tests/allowance.rs read it. */
import { writeFileSync } from 'node:fs'
import { bytesToHex, hexToBytes } from '../packages/canonical/src/index.js'
import { MAX_WINDOW_MS, spend } from '../packages/kernel/src/allowance.js'

const DAY = 86_400_000, MONTH = 30 * DAY, at = 1_798_074_813_436, now = Math.floor(at / MONTH)
const le = (n: number): string => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return bytesToHex(b) }
const row = (window: number, used: number): string => le(window) + le(used)
const cases: { name: string; row: string | null; at: number; units: number; windowMs: number; most: number }[] = [
  { name: 'the first use', row: null, at, units: 3, windowMs: MONTH, most: 100 },
  { name: 'another in the same window', row: row(now, 3), at, units: 4, windowMs: MONTH, most: 100 },
  { name: 'the last that are free', row: row(now, 97), at, units: 3, windowMs: MONTH, most: 100 },
  { name: 'some of them are free', row: row(now, 97), at, units: 10, windowMs: MONTH, most: 100 },
  { name: 'none is left', row: row(now, 100), at, units: 1, windowMs: MONTH, most: 100 },
  { name: 'only asked', row: row(now, 40), at, units: 0, windowMs: MONTH, most: 100 },
  { name: 'asked by somebody who never spent', row: null, at, units: 0, windowMs: MONTH, most: 100 },
  { name: 'the window before is over', row: row(now - 1, 100), at, units: 1, windowMs: MONTH, most: 100 },
  { name: 'only asked, with the window before in the row', row: row(now - 1, 100), at, units: 0, windowMs: MONTH, most: 100 },
  { name: 'a row of another length of window', row: row(Math.floor(at / DAY), 100), at, units: 1, windowMs: MONTH, most: 100 },
  { name: 'the first moment of a window', row: row(now, 100), at: (now + 1) * MONTH, units: 2, windowMs: MONTH, most: 100 },
  { name: 'the last moment of a window', row: row(now, 100), at: (now + 1) * MONTH - 1, units: 2, windowMs: MONTH, most: 100 },
  { name: 'less is free than was spent', row: row(now, 100), at, units: 1, windowMs: MONTH, most: 60 },
  { name: 'more is free than before', row: row(now, 100), at, units: 7, windowMs: MONTH, most: 105 },
  { name: 'nothing is ever free', row: null, at, units: 1, windowMs: MONTH, most: 0 },
  { name: 'time zero', row: null, at: 0, units: 1, windowMs: 1, most: 1 },
  { name: 'the largest numbers', row: null, at: 8_640_000_000_000_000, units: Number.MAX_SAFE_INTEGER, windowMs: MAX_WINDOW_MS, most: Number.MAX_SAFE_INTEGER },
  // These are no settings a log can have
  { name: 'no window', row: null, at, units: 1, windowMs: 0, most: 1 },
  { name: 'too long a window', row: null, at, units: 1, windowMs: MAX_WINDOW_MS + 1, most: 1 },
  { name: 'after the last date', row: null, at: 8_640_000_000_000_001, units: 1, windowMs: DAY, most: 1 },
]
const file = cases.map(c => {
  try {
    const then = spend(c.row === null ? null : hexToBytes(c.row), c.at, c.units, c)
    return { ...c, then: { ...then, row: then.row === null ? null : bytesToHex(then.row) } }
  } catch { return c }
})
writeFileSync(new URL('../packages/kernel/vectors/allowance-v1.json', import.meta.url), `${JSON.stringify({ cases: file }, null, 1)}\n`)
