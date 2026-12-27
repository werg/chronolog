#!/usr/bin/env node
// The build of QuickJS that runs the JavaScript reducers: quickjs-ng with the interface of quickjs-emscripten, with changes of ours. A log names it
// by its hash and carries it (docs/SOVEREIGN_DOMAINS.md §4). To put in another one is one run of this file.
//
//   node tools/pin-quickjs.ts --from <folder>  take quickjs.wasm (and its glue quickjs.mjs, if it is there), and write the manifest and QUICKJS_INTERPRETER_REF
//   node tools/pin-quickjs.ts --check          fail when the committed files aren't those of the manifest
import { spawnSync } from 'node:child_process'
import console from 'node:console'
import { createHash } from 'node:crypto'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { parseArgs } from 'node:util'

const root = resolve(import.meta.dirname, '..'), home = join(root, 'packages/materializer')
const files = {
  wasm: join(home, 'wasm/quickjs.wasm'), glue: join(home, 'wasm/quickjs.mjs'), ffi: join(home, 'wasm/quickjs-ffi.mjs'),
  manifest: join(home, 'wasm/quickjs.manifest.json'), ref: join(home, 'src/quickjs-interpreter-artifact.ts'),
}
const sha256 = (path: string): string => createHash('sha256').update(readFileSync(path)).digest('hex')
const manifest = (): string => JSON.stringify({ format: 1, wasmSha256: sha256(files.wasm), wasmBytes: readFileSync(files.wasm).byteLength, glueSha256: sha256(files.glue), ffiSha256: sha256(files.ffi) }, null, 2) + '\n'
function fail(message: string): never {
  console.error(message)
  process.exit(1)
}

const { values } = parseArgs({ options: { check: { type: 'boolean' }, from: { type: 'string' } } })
if (values.check === true) {
  if (manifest() !== readFileSync(files.manifest, 'utf8')) fail('QUICKJS_STALE: the files of QuickJS are not those of packages/materializer/wasm/quickjs.manifest.json. Run: node tools/pin-quickjs.ts --from <folder of the build>')
  console.log('quickjs.wasm is that of its manifest', sha256(files.wasm))
} else {
  const { from } = values
  if (from === undefined || !existsSync(join(from, 'quickjs.wasm'))) fail('QUICKJS_BUILD_MISSING: --from names a folder with quickjs.wasm')
  for (const [name, to] of [['quickjs.wasm', files.wasm], ['quickjs.mjs', files.glue]] as const) if (existsSync(join(from, name))) writeFileSync(to, readFileSync(join(from, name)))
  writeFileSync(files.manifest, manifest())
  // The name of the interpreter is over its whole body, which the package itself makes
  const named = spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', `
    const { ownInterpreterBody } = await import('./packages/materializer/src/quickjs-interpreter.ts'), { computeBlobDagHash } = await import('./packages/records/src/index.ts')
    process.stdout.write('cas:sha256-' + computeBlobDagHash(await ownInterpreterBody()))`], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] }).stdout
  if (!/^cas:sha256-[0-9a-f]{64}$/u.test(named)) fail('QUICKJS_REF_FAILED: the interpreter\'s body was not made')
  const artifact = readFileSync(files.ref, 'utf8'), pin = /cas:sha256-[0-9a-f]{64}/u
  if (!pin.test(artifact)) fail('QUICKJS_REF_FAILED: quickjs-interpreter-artifact.ts names none')
  writeFileSync(files.ref, artifact.replace(pin, named))
  console.log(`quickjs.wasm ${sha256(files.wasm)}; the interpreter ${named}`)
}
