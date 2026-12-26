import { bundledNpmNotices } from '../../tools/lib/bundled-notices.ts'
import { build, context, transform, type BuildOptions } from 'esbuild'
import { copyFile, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { join, resolve } from 'node:path'
import process from 'node:process'
import console from 'node:console'

const root = resolve(import.meta.dirname, '../..')
const output = join(root, 'artifacts/playground')
const require = createRequire(join(root, 'packages/materializer/package.json'))
await rm(join(output, 'chunks'), { recursive: true, force: true })
await mkdir(output, { recursive: true })
for (const file of ['index.html', 'style.css', 'article.html', 'walkthrough.html']) {
  await copyFile(join(import.meta.dirname, file), join(output, file))
}
// Emit browser/downloadable ESM `.mjs` from the TypeScript sources.
for (const base of ['app', 'starter']) {
  const source = await readFile(join(import.meta.dirname, `${base}.ts`), 'utf8')
  const { code } = await transform(source, { loader: 'ts', format: 'esm', target: 'es2022' })
  await writeFile(join(output, `${base}.mjs`), code)
}
for (const file of ['reservations.mp4', 'transcript.txt']) {
  await copyFile(join(import.meta.dirname, 'media', file), join(output, file))
}
const starter = await readFile(join(output, 'starter.mjs'), 'utf8')
const tutorial = await readFile(join(import.meta.dirname, 'tutorial.html'), 'utf8')
await writeFile(join(output, 'tutorial.html'), tutorial.replace('<!-- STARTER -->', () =>
  starter.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')))
await copyFile(join(root, 'bench/results/ordered-replay.json'), join(output, 'benchmarks.json'))
await copyFile(join(root, 'packages/sqlite-cas/wasm/sqlite-cas.wasm'), join(output, 'sqlite-cas.wasm'))
await copyFile(join(require.resolve('@jitl/quickjs-ng-wasmfile-release-sync/package.json'), '../dist/emscripten-module.wasm'), join(output, 'quickjs.wasm'))
// Publish readable experiment and benchmark sources alongside the optimized worker.
for (const path of [
  'bench/ordered-replay.ts',
  'examples/local-log.ts',
  'examples/seat-log.ts',
  'examples/playground/peer.ts',
  'examples/playground/policies.ts',
  'examples/playground/app.ts',
]) {
  const target = join(output, 'source', path)
  await mkdir(resolve(target, '..'), { recursive: true })
  await copyFile(join(root, path), target)
}
// Splitting keeps lazily imported builtins (such as binaryen, ~10 MB) in chunks the page never fetches.
const options: BuildOptions = {
  absWorkingDir: root,
  metafile: true,
  entryPoints: [join(import.meta.dirname, 'peer.ts')],
  outdir: output,
  entryNames: '[name]',
  chunkNames: 'chunks/[name]-[hash]',
  outExtension: { '.js': '.mjs' },
  splitting: true,
  bundle: true,
  platform: 'browser',
  format: 'esm',
  external: ['module'],
  minify: true,
}
const server = process.argv.includes('--serve') ? await context(options) : null
const { metafile } = server ? await server.rebuild() : await build(options)
if (!metafile) throw new Error('esbuild produced no metafile')
const notices = await bundledNpmNotices(root, Object.keys(metafile.inputs))
await copyFile(join(root, 'LICENSE'), join(output, 'LICENSE'))
await writeFile(
  join(output, 'THIRD_PARTY_NOTICES.txt'),
  notices
  + '\nsqlite-vec v0.1.9 (MIT OR Apache-2.0)\n'
  + await readFile(join(root, 'packages/sqlite-cas/vendor/sqlite-vec.LICENSE-MIT'), 'utf8')
  + await readFile(join(root, 'packages/sqlite-cas/vendor/sqlite-vec.LICENSE-APACHE'), 'utf8'),
)
if (server) {
  const { port } = await server.serve({ servedir: output, host: '127.0.0.1', port: Number(process.env.PORT ?? 0) })
  console.log(`Open http://127.0.0.1:${port}/`)
} else {
  console.log(output)
}
