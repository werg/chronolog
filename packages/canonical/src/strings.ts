/**
 * Deterministic string order by Unicode code point (the order of the strings' UTF-8 bytes, and of
 * canonical CBOR text keys). Locale- and engine-independent, unlike `localeCompare`; unlike `<` on
 * JS strings it ranks astral characters after U+E000..U+FFFF, as UTF-8 does.
 */
export function compareCodePoints(left: string, right: string): number {
  const n = Math.min(left.length, right.length)
  for (let i = 0; i < n; i++) {
    const a = left.charCodeAt(i)
    const b = right.charCodeAt(i)
    if (a === b) continue
    // Surrogates (U+D800..U+DFFF) encode code points above U+FFFF: rank them above U+E000..U+FFFF.
    const ra = a >= 0xd800 && a <= 0xdfff ? a + 0x2000 : a >= 0xe000 ? a - 0x800 : a
    const rb = b >= 0xd800 && b <= 0xdfff ? b + 0x2000 : b >= 0xe000 ? b - 0x800 : b
    return ra - rb
  }
  return left.length - right.length
}

/** Comparator for `[key, value]` entries by key in code-point order. */
export function compareEntryKeys(left: readonly [string, unknown], right: readonly [string, unknown]): number {
  return compareCodePoints(left[0], right[0])
}
