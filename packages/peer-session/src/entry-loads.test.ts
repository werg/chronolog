// What a page or a worker loads at once with an entry of this package (docs/PERFORMANCE.md, "What a page
// loads"). Packing for release refuses the same.
import { resolve } from 'node:path'
import { build } from 'esbuild'
import { describe, expect, it } from 'vitest'
import { bundlePortableEntries, entriesLoadedTooEarly, loadedTooEarly } from '../../../tools/lib/session-entries.mjs'

const root = resolve(import.meta.dirname, '../../..')

describe('what an entry loads at once', () => {
  it('is nothing that it needs only later', async () => {
    const { bundled, browserBundled } = await bundlePortableEntries(root, resolve(root, 'unwritten'))
    expect(entriesLoadedTooEarly(root, [bundled.metafile, browserBundled.metafile])).toEqual([])
  }, 60_000)

  it('names the imports that lead to a heavy module, and lets a dynamic import have it', async () => {
    const texts: Record<string, string> = {
      'packages/peer-session/src/eager.ts': "export { helper } from './nodes.ts'",
      'packages/peer-session/src/lazy.ts': "export const sandbox = () => import('../../materializer/src/quickjs-sandbox.ts')",
      'packages/peer-session/src/nodes.ts': "import { sandbox } from '../../materializer/src/quickjs-sandbox.ts'\nexport const helper = () => sandbox()",
      'packages/materializer/src/quickjs-sandbox.ts': 'export const sandbox = () => 1',
    }
    const { metafile } = await build({
      absWorkingDir: root, outdir: resolve(root, 'unwritten'), write: false, bundle: true, splitting: true, format: 'esm', metafile: true,
      entryPoints: ['packages/peer-session/src/eager.ts', 'packages/peer-session/src/lazy.ts'],
      plugins: [{ name: 'texts', setup(b) {
        b.onResolve({ filter: /.*/ }, args => ({ path: args.kind === 'entry-point' ? resolve(root, args.path) : resolve(args.resolveDir, args.path) }))
        b.onLoad({ filter: /.*/ }, args => ({ contents: texts[args.path.slice(root.length + 1).replaceAll('\\', '/')]!, resolveDir: resolve(args.path, '..'), loader: 'ts' }))
      } }],
    })
    expect(loadedTooEarly(metafile, { index: 'packages/peer-session/src/eager.ts' })).toEqual([
      'index loads at once what it needs later: packages/peer-session/src/eager.ts -> packages/peer-session/src/nodes.ts -> packages/materializer/src/quickjs-sandbox.ts',
    ])
    expect(loadedTooEarly(metafile, { index: 'packages/peer-session/src/lazy.ts' })).toEqual([])
  })
})
