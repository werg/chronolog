import { crc32 as zlibCrc32 } from 'node:zlib'
import { describe, expect, it } from 'vitest'
import { crc32, decodeRecordValue, encodeRecordValue, MAX_RECORD_ENVELOPE_BYTES } from './record-envelope.js'

describe('shared durable record envelope', () => {
  it('rejects key, version, checksum and truncation corruption', async () => {
    const data = Uint8Array.of(1, 2)
    const good = await encodeRecordValue('key', data)
    expect(await decodeRecordValue('key', good, 'RECORD_CORRUPT')).toEqual(data)
    const wrongVersion = good.slice(); wrongVersion[0] = 1
    const wrongChecksum = good.slice(); wrongChecksum[good.length - 1] = wrongChecksum[good.length - 1]! ^ 0xff
    const invalid = [
      wrongVersion,
      await encodeRecordValue('another-key', data),
      wrongChecksum,
      good.slice(0, 6),
      new Uint8Array(),
      Uint8Array.of(0xff),
    ]
    for (const raw of invalid) await expect(decodeRecordValue('key', raw, 'RECORD_CORRUPT')).rejects.toThrow('RECORD_CORRUPT')
    await expect(decodeRecordValue('key', new Uint8Array(MAX_RECORD_ENVELOPE_BYTES + 1), 'RECORD_CORRUPT')).rejects.toThrow('RECORD_CORRUPT')
    await expect(encodeRecordValue('', data)).rejects.toThrow('RECORD_KEY_INVALID')
    await expect(encodeRecordValue('a'.repeat(4097), data)).rejects.toThrow('RECORD_KEY_INVALID')
  })
})

describe('crc32', () => {
  it('gives the standard CRC-32 of any length, at any offset into its buffer', () => {
    const data = new Uint8Array(4096)
    for (let i = 0; i < data.length; i++) data[i] = (i * 2654435761) >>> 24
    for (let from = 0; from < 9; from++) {
      for (const length of [0, 1, 7, 8, 9, 15, 16, 17, 255, 1024, 4000]) {
        const part = data.subarray(from, from + length)
        expect(crc32(part)).toBe(zlibCrc32(part))
      }
    }
    expect(crc32(new TextEncoder().encode('123456789'))).toBe(0xcbf43926)
  })
})
