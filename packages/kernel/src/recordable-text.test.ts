import { describe, expect, it } from 'vitest'
import { TextKeysMergedError, wellFormedText } from './recordable-text.js'

describe('wellFormedText', () => {
  it('puts U+FFFD for each half of a character, in keys too, and leaves everything else alone', () => {
    expect(wellFormedText('a\ud83d')).toBe('a\ufffd')
    expect(wellFormedText('\ude00\ud83d\ud83d\ude00')).toBe('\ufffd\ufffd\u{1f600}')
    expect(wellFormedText({ '\ud83d': [1, { t: 'x\ude00' }], b: null })).toEqual({ '\ufffd': [1, { t: 'x\ufffd' }], b: null })
    const bytes = new Uint8Array([1])
    const fine = { '\ufeffk': ['\ufeff', '\0', '\ufffe', '\u{1f600}', 1.5, true, bytes], n: { __proto__: null, a: 1 } }
    expect(wellFormedText(fine)).toBe(fine)
  })

  it('refuses two keys that become the same', () => {
    expect(() => wellFormedText({ 'a\ud83d': 1, 'a\ude00': 2 })).toThrow(TextKeysMergedError)
    expect(() => wellFormedText([{ '\ud83d': 1, '\ufffd': 2 }])).toThrow(TextKeysMergedError)
  })
})
