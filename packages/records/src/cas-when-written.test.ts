import { utf8 } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from './bytes-store.js'
import { ContentAddressedStore } from './cas.js'

describe('waiting for a node to be written', () => {
  it('calls once when one of them can be read, whichever way it is written, and never after the wait ended', async () => {
    const other = new ContentAddressedStore({ store: new MemoryBytesStore() }), words = ['one', 'two', 'three', 'four'].map(utf8)
    const hashes = await Promise.all(words.map(w => other.put(w, [], 'public')))
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), calls: string[] = []
    cas.whenWritten([hashes[0]!, hashes[1]!], () => { calls.push('first') })
    cas.whenWritten([hashes[1]!], () => { calls.push('second'); throw new Error('its own failure') })
    const stop = cas.whenWritten([hashes[2]!], () => { calls.push('stopped') })
    cas.whenWritten([hashes[3]!], () => { calls.push('batch') })
    await cas.put(utf8('something else'), [], 'public')
    expect(calls).toEqual([])
    await cas.putManyVerified([{ hash: hashes[1]!, bytes: words[1]!, partition: 'public' }])
    expect(calls).toEqual(['first', 'second'])
    expect((await cas.get(hashes[1]!, 'public'))?.bytes).toEqual(words[1])
    await cas.put(words[0]!, [], 'public')
    stop()
    await cas.put(words[2]!, [], 'public')
    expect(calls).toEqual(['first', 'second'])
    const batch = cas.beginBatch()
    cas.putSync(words[3]!, [], 'public')
    expect(calls).toEqual(['first', 'second'])
    await cas.flushBatch(batch)
    expect(calls).toEqual(['first', 'second', 'batch'])
  })
})
