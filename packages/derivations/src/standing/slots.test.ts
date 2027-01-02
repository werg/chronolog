import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { expect, it } from 'vitest'
import { bytesToHex, concatBytes, hexToBytes } from '@chronolog/canonical'
import { changed, due, leafOf, leafText, mayAct, noSlots, turn } from './index.js'

const lines = readFileSync(new URL('./standing.vectors.txt', import.meta.url), 'utf8').split('\n').filter(line => line !== '' && !line.startsWith('#'))
const said = (value: number | null): string => value === null ? '-' : String(value)
const u64 = (digits: string): Uint8Array => hexToBytes(BigInt(digits).toString(16).padStart(16, '0'))

/** Each gives what stands after `=`. */
const asked: Readonly<Record<string, (words: readonly string[]) => string>> = {
  due([first, every, until, n]) { return said(due({ first: Number(first), every: Number(every) }, Number(until), Number(n))) },
  changed([atMost, per, until, began, times]) {
    const made: number[] = []
    let slots = noSlots(Number(began))
    for (const at of times!.split(',').map(Number)) {
      const next = changed({ atMost: Number(atMost), per: Number(per) }, Number(until), slots, at)
      if (next === null) continue
      expect(next.next).toBe(slots.next + 1)
      made.push(at)
      slots = next
    }
    return made.join(',') || '-'
  },
  turn([at, grace, seats, now]) { return said(turn(Number(at), Number(grace), Number(seats), Number(now))) },
  may_act([at, late, now, acted]) { return String(mayAct(Number(at), Number(late), Number(now), acted === 'true')) },
  leaf([salt, task, n, fresh, result, units, output, act]) {
    const leaf = {
      salt: hexToBytes(salt!), task: task!, n: Number(n), fresh: hexToBytes(fresh!), said: concatBytes(hexToBytes(result!), u64(units!)),
      output: hexToBytes(output!), act: hexToBytes(act!),
    }
    const text = leafText(leaf)
    expect(bytesToHex(leafOf(leaf))).toBe(createHash('sha256').update(text).digest('hex'))
    return `${bytesToHex(text)} ${bytesToHex(leafOf(leaf))}`
  },
}

it('says what the vectors say, as the Rust does', () => {
  const seen = new Set<string>()
  for (const line of lines) {
    const [given, wants] = line.split(' = ') as [string, string], [what, ...words] = given.split(' ') as [string, ...string[]]
    expect(asked[what]!(words), line).toBe(wants)
    seen.add(what)
  }
  expect([...seen].sort()).toEqual(Object.keys(asked).sort())
})

it('takes no fraction and nothing below zero', () => {
  expect(() => due({ first: 0, every: 60_000 }, 100, 0.5)).toThrow(RangeError)
  expect(() => due({ first: 0, every: 60_000 }, 100, -1)).toThrow(RangeError)
  expect(() => turn(0, 60_000, 2, Number.NaN)).toThrow(RangeError)
  expect(() => mayAct(0, 2 ** 53, 1, false)).toThrow(RangeError)
  expect(() => changed({ atMost: 1, per: 1000 }, 1000, noSlots(0), 1.5)).toThrow(RangeError)
})
