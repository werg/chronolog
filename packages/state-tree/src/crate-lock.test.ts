import { expect, it } from 'vitest'
import { lockedFor } from '../../../tools/lib/crate-lock.ts'

const entry = (name: string, version: string, needs: readonly string[] = []) =>
  `[[package]]\nname = "${name}"\nversion = "${version}"\n${needs.length === 0 ? '' : `dependencies = [\n${needs.map(n => ` "${n}",\n`).join('')}]\n`}\n`
const lock = (...entries: readonly string[]) => `version = 4\n\n${entries.join('')}`
const before = lock(entry('hash', '1.0.0'), entry('tree', '0.1.0', ['hash']))

it('a crate that the program is not built from changes nothing, even where it brings a second version of a name', () => {
  const after = lock(entry('hash', '1.0.0'), entry('hash', '2.0.0'), entry('other', '0.1.0', ['hash 2.0.0']), entry('tree', '0.1.0', ['hash 1.0.0']))
  expect(lockedFor(after, ['tree'])).toBe(lockedFor(before, ['tree']))
})

it('another version of what it is built from, however deep, changes it', () => {
  const deep = (version: string) => lock(entry('bits', version), entry('hash', '1.0.0', ['bits']), entry('tree', '0.1.0', ['hash']))
  expect(lockedFor(deep('1.0.1'), ['tree'])).not.toBe(lockedFor(deep('1.0.0'), ['tree']))
  expect(lockedFor(lock(entry('hash', '1.0.1'), entry('tree', '0.1.0', ['hash'])), ['tree'])).not.toBe(lockedFor(before, ['tree']))
  expect(() => lockedFor(before, ['gone'])).toThrow('CRATE_LOCK')
})
