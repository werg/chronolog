import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { ownedTempDir } from '../../../tools/lib/owned-temp.ts'
import { join } from 'node:path'
import { build } from 'esbuild'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { createWorkerdWasmPlugin } from './workerd-plugin.js'

let dir: string
beforeEach(() => { dir = ownedTempDir('chronolog-workerd-plugin-') })
afterEach(() => { rmSync(dir, { recursive: true, force: true }) })

function write(path: string, contents: string | Uint8Array): string {
  const full = join(dir, path)
  mkdirSync(join(full, '..'), { recursive: true })
  writeFileSync(full, contents)
  return full
}

const wasmA = new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1])
const wasmB = new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 2])

describe('createWorkerdWasmPlugin', () => {
  it('resolves nested (pnpm-style) packages, hash-names colliding basenames, and stubs node:module', async () => {
    // The package lives only beside its importer: nothing under <root>/node_modules.
    write('pkgs/materializer/node_modules/@chronolog/peer-session/package.json',
      JSON.stringify({ name: '@chronolog/peer-session', version: '0.0.0', exports: { './quickjs.wasm': './wasm/quickjs.wasm' } }))
    write('pkgs/materializer/node_modules/@chronolog/peer-session/wasm/quickjs.wasm', wasmA)
    write('pkgs/materializer/src/index.js', `
      import quickjs from '@chronolog/peer-session/quickjs.wasm'
      import local from './quickjs.wasm'
      import { createRequire } from 'node:module'
      import { createRequire as bare } from 'module'
      export { quickjs, local, createRequire, bare }
    `)
    write('pkgs/materializer/src/quickjs.wasm', wasmB)

    const assets: Array<[string, string]> = []
    const outDir = join(dir, 'out/engine')
    const result = await build({
      entryPoints: [join(dir, 'pkgs/materializer/src/index.js')],
      outfile: join(outDir, 'worker.mjs'),
      bundle: true,
      platform: 'browser',
      format: 'esm',
      write: true,
      logLevel: 'silent',
      plugins: [createWorkerdWasmPlugin({ outDir, rootDir: dir, onAsset: (name, source) => assets.push([name, source]) })],
    })
    expect(result.errors).toEqual([])

    const names = assets.map(([name]) => name)
    expect(new Set(names).size).toBe(2)
    for (const name of names) expect(name).toMatch(/^quickjs\.[0-9a-f]{16}\.wasm$/u)
    expect(readdirSync(outDir).filter(f => f.endsWith('.wasm')).sort()).toEqual([...names].sort())

    const bySource = new Map(assets.map(([name, source]) => [source, name]))
    const nested = [...bySource].find(([source]) => source.includes('node_modules'))
    expect(nested).toBeDefined()
    expect(new Uint8Array(readFileSync(join(outDir, nested![1])))).toEqual(wasmA)
    const local = [...bySource].find(([source]) => !source.includes('node_modules'))
    expect(new Uint8Array(readFileSync(join(outDir, local![1])))).toEqual(wasmB)

    const bundle = readFileSync(join(outDir, 'worker.mjs'), 'utf8')
    for (const name of names) expect(bundle).toContain(`./${name}`)
    expect(bundle).toContain('node:module is unavailable in Cloudflare Workers')
  })

  it('stubs omitted embedded base64 WASM chunks while preserving RIGHTS_REF', async () => {
    const rightsRef = `cas:sha256-${'ab'.repeat(32)}`
    write('src/chunks/wasm-native-prover-wasm-UNMVPHGY.mjs', 'export const WASM_NATIVE_PROVER_WASM = { size: 999, base64: "PROVER_BIG_PAYLOAD" };')
    write('src/chunks/tree-wasm-BW7J6ERJ.mjs', 'export const TREE_WASM = { size: 999, base64: "TREE_BIG_PAYLOAD" };')
    write('src/chunks/rights-wasm-JSQLGWPS.mjs', `export const RIGHTS_REF = ${JSON.stringify(rightsRef)};\nexport const RIGHTS_WASM = { size: 999, base64: "RIGHTS_BIG_PAYLOAD" };`)
    write('src/entry.js', `
      import { WASM_NATIVE_PROVER_WASM } from './chunks/wasm-native-prover-wasm-UNMVPHGY.mjs'
      import { TREE_WASM } from './chunks/tree-wasm-BW7J6ERJ.mjs'
      import { RIGHTS_REF, RIGHTS_WASM } from './chunks/rights-wasm-JSQLGWPS.mjs'
      export { WASM_NATIVE_PROVER_WASM, TREE_WASM, RIGHTS_REF, RIGHTS_WASM }
    `)

    const outDir = join(dir, 'out/omit')
    const result = await build({
      entryPoints: [join(dir, 'src/entry.js')],
      outfile: join(outDir, 'worker.mjs'),
      bundle: true,
      platform: 'browser',
      format: 'esm',
      write: true,
      logLevel: 'silent',
      plugins: [createWorkerdWasmPlugin({ outDir, rootDir: dir, omitEmbeddedWasm: ['wasm-native', 'tree', 'rights'] })],
    })
    expect(result.errors).toEqual([])
    const bundle = readFileSync(join(outDir, 'worker.mjs'), 'utf8')
    expect(bundle).not.toContain('PROVER_BIG_PAYLOAD')
    expect(bundle).not.toContain('TREE_BIG_PAYLOAD')
    expect(bundle).not.toContain('RIGHTS_BIG_PAYLOAD')
    expect(bundle).toContain(rightsRef)
  })

})
