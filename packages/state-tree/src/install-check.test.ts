import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it, vi } from 'vitest'

describe('installStateTree shares a precompiled module with tree-check (workerd)', () => {
  it('verifies witnesses via check() without compiling tree-check.wasm when only installStateTree was called', async () => {
    vi.resetModules()
    const treeWasm = readFileSync(fileURLToPath(new URL('../wasm/tree.wasm', import.meta.url)))
    const compiled = new WebAssembly.Module(treeWasm)
    const { installStateTree, Tree } = await import('./index.js')
    const { check } = await import('./check.js')
    installStateTree(compiled)

    const tree = Tree.of({ hello: 'world' })
    const proof = tree.prove(['hello'])
    const root = tree.root
    tree.release()

    const compileSpy = vi.spyOn(WebAssembly, 'Module').mockImplementation(() => {
      throw new Error('Wasm code generation disallowed by embedder')
    })
    try {
      const answer = check(root, ['hello'], proof)
      expect(answer.found).toBe('value')
      if (answer.found === 'value') expect(answer.value).toBe('world')
    } finally {
      compileSpy.mockRestore()
    }
  })
})
