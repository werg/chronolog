import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { installStateTree, Tree } from './index.js'
import { check as checkAlone, preloadTreeCheck } from './check.js'

describe('installed state tree satisfies tree-check without runtime wasm compilation', () => {
  it('reuses the module passed to installStateTree for check() and preloadTreeCheck()', async () => {
    const wasmBytes = readFileSync(resolve(import.meta.dirname, '../wasm/tree.wasm'))
    const compiled = new WebAssembly.Module(wasmBytes)
    installStateTree(compiled)

    const tree = Tree.of({ hello: 'world', n: 42 })
    const proof = tree.prove(['hello'])

    const origModule = WebAssembly.Module
    const origCompile = WebAssembly.compile
    const blocked = () => { throw new Error('runtime wasm compilation is disabled') }
    WebAssembly.Module = blocked as unknown as typeof WebAssembly.Module
    WebAssembly.compile = blocked
    try {
      await preloadTreeCheck()
      const answer = checkAlone(tree.root, ['hello'], proof)
      expect(answer).toMatchObject({ found: 'value', value: 'world' })
    } finally {
      WebAssembly.Module = origModule
      WebAssembly.compile = origCompile
      tree.release()
    }
  })
})
