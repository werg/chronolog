import { describe, expect, it } from 'vitest'

import { base64UrlToBytes } from './bytes.js'

describe('portable base64url', () => {
  it('rejects aliases, padding and nonzero unused bits', () => {
    for (const value of ['a', 'Zg==', 'Zh', '+w', '/w', ' Zg']) expect(() => base64UrlToBytes(value)).toThrow()
  })
})
