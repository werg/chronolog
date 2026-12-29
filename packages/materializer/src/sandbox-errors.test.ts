import { setFlagsFromString } from 'node:v8'
import { runInNewContext } from 'node:vm'
import { describe, expect, it } from 'vitest'
import { MissingContentTreeError, MissingDependencyError, PendingWasmCompileError } from './sandbox-errors.js'

describe('an error that a step starts over with', () => {
  it('holds nothing of the calls that were under way when it was made', async () => {
    setFlagsFromString('--expose-gc')
    const collect = runInNewContext('gc') as () => void, hash = '0'.repeat(64)
    for (const make of [
      () => new MissingDependencyError(hash),
      () => new MissingContentTreeError(hash, hash),
      () => new PendingWasmCompileError(async () => {}, () => {}),
    ]) {
      // As a host call of a program: a function on the stack that sees the program's memory
      const under = (): { error: Error; memory: WeakRef<object> } => {
        const memory = { bytes: new Uint8Array(1) }, hostCall = (): Error => { memory.bytes[0] = 1; return make() }
        return { error: hostCall(), memory: new WeakRef(memory) }
      }
      const { error, memory } = under()
      await new Promise(done => setTimeout(done))
      collect()
      expect(memory.deref(), error.name).toBeUndefined()
      expect(error.stack).toContain(error.message)
    }
  })
})
