import { describe, expect, it } from 'vitest'
import { CasMissingNodeError, hydrateCasRead } from './cas-errors.js'
import { ContentAddressedStore, MemoryBytesStore } from './index.js'

describe('shared CAS read faults', () => {
  it('hydrates a branded fault from another module instance and preserves the partition', async () => {
    const store = new MemoryBytesStore()
    const bytes = Uint8Array.of(1, 2, 3)
    const hash = await new ContentAddressedStore({ store }).put(bytes, [], 'private')
    const reader = new ContentAddressedStore({ store })
    const fault = Object.assign(new Error(), { [Symbol.for('chronolog.CasMissingNodeError')]: true, hash, partition: 'private' })
    expect(fault).toBeInstanceOf(CasMissingNodeError)
    expect(Symbol.for('chronolog.CasMissingNodeError') in new CasMissingNodeError(hash, 'private')).toBe(true)
    const value = await hydrateCasRead(reader, () => {
      const node = reader.getSync(hash, 'private')
      if (node === null) throw fault
      return node.bytes
    })
    expect(value).toEqual(bytes)
    const denied = new CasMissingNodeError(hash, 'public')
    await expect(hydrateCasRead(reader, () => { throw denied })).rejects.toBe(denied)
  })
})
