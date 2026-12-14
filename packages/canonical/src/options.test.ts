import { describe, expect, it } from 'vitest'
import { assertKnownOptions, optionKeys } from './options.js'

interface Bag { readonly a?: number; readonly b?: string }
const KNOWN = optionKeys<Bag>()(['a', 'b'])

describe('assertKnownOptions', () => {
  it('refuses a key outside the known set: TypeError OPTION_UNKNOWN:<key> (<where>)', () => {
    expect(() => assertKnownOptions({ a: 1, settlement: 'none' }, KNOWN, 'probe')).toThrow(new TypeError('OPTION_UNKNOWN:settlement (probe)'))
    // Refused whatever it holds, undefined included: a misspelt key is a mistake even unset
    expect(() => assertKnownOptions({ webSocket: undefined }, KNOWN, 'probe')).toThrow('OPTION_UNKNOWN:webSocket (probe)')
  })

  it('takes known keys, known keys holding undefined, an empty bag, and no bag at all', () => {
    expect(() => assertKnownOptions({ a: 1, b: 'x' }, KNOWN, 'probe')).not.toThrow()
    expect(() => assertKnownOptions({ a: undefined }, KNOWN, 'probe')).not.toThrow()
    expect(() => assertKnownOptions({}, KNOWN, 'probe')).not.toThrow()
    expect(() => assertKnownOptions(undefined, KNOWN, 'probe')).not.toThrow()
    expect(() => assertKnownOptions(null, KNOWN, 'probe')).not.toThrow()
  })

  it('optionKeys lists exactly the type\'s keys: an extra or a missing key fails to compile', () => {
    // @ts-expect-error 'c' is not a key of Bag
    optionKeys<Bag>()(['a', 'b', 'c'])
    // @ts-expect-error 'b' is missing: the call asks for it as a second argument
    optionKeys<Bag>()(['a'])
    expect([...KNOWN]).toEqual(['a', 'b'])
  })
})
