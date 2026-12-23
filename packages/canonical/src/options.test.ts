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
})
