import { readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { compareBytes, utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, putDerivationNode, readBlobDag } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { evaluateDerivation } from './derivation.js'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { createWasiCasRunner } from './wasi-cas-runner.js'
import { assertImageable } from './wasm-image.js'

/** `guests/self-image/example`: loads a list of words, writes itself out with it, and then answers about texts. */
const program = new Uint8Array(readFileSync(new URL('./fixtures/self-image/words.wasm', import.meta.url)))
const LIST = Array.from({ length: 5000 }, (_, i) => `word${i * 7 % 5000}`).join(' ')

/** Runs `program` as a derivation that takes `module` for its own bytes. */
async function image(module: Uint8Array = program): Promise<Uint8Array<ArrayBuffer>> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const put = async (bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash)
  const drv = await putDerivationNode(cas, {
    format: 'chronolog-drv/v2', profile: 'wasi-cas-v1', fn: casRef(await cas.put(program, [], 'public')),
    inputs: [{ name: 'module', ref: await put(module) }, { name: 'words', ref: await put(utf8(LIST)) }],
    params: {}, limits: { maxMemoryBytes: 64 << 20, maxFuel: 1e9 }, verifiable: true,
  }, 'public')
  const sandbox = new QuickJsSandbox()
  try {
    const { outputRef } = await evaluateDerivation({ drvRefOrHash: drv.ref, cas, sandbox, runners: { 'wasi-cas-v1': { '*': createWasiCasRunner() } } })
    const made = await readBlobDag(cas, parseCasRef(outputRef))
    if (made === null) throw new Error('the image is not in the store')
    return new Uint8Array(made)
  } finally { sandbox.dispose() }
}

function start(bytes: Uint8Array<ArrayBuffer>) {
  const module = new WebAssembly.Module(bytes), none = () => { throw new Error('an image asks its host for nothing') }
  const { exports } = new WebAssembly.Instance(module, { wasi_snapshot_preview1: Object.fromEntries(WebAssembly.Module.imports(module).map(i => [i.name, none])) })
  const { memory, room, ...ask } = exports as unknown as { memory: WebAssembly.Memory; room: (n: number) => number; known: () => number; times: () => number }
  return (entry: 'known' | 'times', text: string) => {
    const bytes = utf8(text), at = room(bytes.length)
    new Uint8Array(memory.buffer).set(bytes, at)
    return ask[entry]()
  }
}

describe('a program that writes itself out with its memory', () => {
  it('goes on from there in every instance, with the same bytes each time it is made', async () => {
    const one = await image()
    expect(compareBytes(one, await image())).toBe(0)
    for (let i = 0; i < 2; i++) {
      const ask = start(one)
      expect(ask('known', 'word0 word4999 word5000 nothing word17')).toBe(3)
      // What one instance counts, the next doesn't know
      expect([ask('times', 'word17'), ask('times', 'word18'), ask('times', 'word5000')]).toEqual([2, 1, 0])
    }
  }, 60_000)

  it('refuses a module that holds something outside its memory', async () => {
    const changed = (change: (m: binaryen.Module) => void): Uint8Array => {
      const m = binaryen.readBinary(program)
      try { change(m); return m.emitBinary() } finally { m.dispose() }
    }
    const refuses = async (change: (m: binaryen.Module) => void) => { await expect(image(changed(change))).rejects.toThrow('WASI_NONZERO_EXIT:1') }
    await image(changed(() => {}))
    await refuses(m => { m.addGlobal('counter', binaryen.i32, true, m.i32.const(0)) })
    await refuses(m => { m.addTable('second', 1, 1) })
    await refuses(m => { m.setStart(m.addFunction('first', binaryen.none, binaryen.none, [], m.nop())) })

    expect(() => { assertImageable(program) }).not.toThrow()
    const writes = binaryen.parseText('(module (table $t 1 1 funcref) (func (export "f") (table.set $t (i32.const 0) (ref.null func))))')
    try { writes.setFeatures(binaryen.Features.ReferenceTypes); expect(() => { assertImageable(writes.emitBinary()) }).toThrow('table_changes') } finally { writes.dispose() }
  }, 60_000)
})
