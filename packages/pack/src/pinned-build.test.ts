import { mkdir, rm, writeFile } from 'node:fs/promises'
import { ownedTempDir } from '../../../tools/lib/owned-temp.mjs'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { ContentAddressedStore, decodeDerivationNode, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { evaluateDerivation, QuickJsSandbox } from '@chronolog/materializer'
import { createPinnedBuildRunner, ESBUILD_BUILDER_REF, packReducers } from './index.js'

const dirs: string[] = []
afterEach(async () => { for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true }) })

async function workspace(prefix: string): Promise<string> {
  const dir = ownedTempDir(prefix)
  dirs.push(dir)
  await mkdir(join(dir, 'src', 'lib'), { recursive: true })
  await mkdir(join(dir, 'node_modules', 'tiny-math'), { recursive: true })
  await writeFile(join(dir, 'src', 'reducer.ts'), [
    "import { double } from './lib/util'",
    "import { add } from 'tiny-math'",
    'export default { reduce(state: number | null, tx: { payload: { v: number } }) { return { ok: true, state: add(state ?? 0, double(tx.payload.v)) } } }',
  ].join('\n'))
  await writeFile(join(dir, 'src', 'lib', 'util.ts'), 'export const double = (x: number): number => x * 2\n')
  await writeFile(join(dir, 'node_modules', 'tiny-math', 'package.json'), JSON.stringify({ name: 'tiny-math', version: '1.0.0', module: 'index.js' }))
  await writeFile(join(dir, 'node_modules', 'tiny-math', 'index.js'), 'export function add(a, b) { return a + b }\nexport function unused() { return 0 }\n')
  return dir
}

async function packIn(dir: string, env: Record<string, string>) {
  const saved = Object.fromEntries(Object.keys(env).map(k => [k, process.env[k]]))
  Object.assign(process.env, env)
  try {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const packed = await packReducers({ cwd: dir, cas, entries: { app: { path: 'src/reducer.ts', name: 'app', version: '1.0.0' } } })
    return { cas, entry: packed.entries.app! }
  } finally {
    for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v }
  }
}

describe('pinned, reproducible packer builds', () => {
  it('packs the same source in different directories and environments to byte-identical output, and any verifier re-derives it', async () => {
    const a = await packIn(await workspace('chronolog-pack-a-'), { TZ: 'UTC', LANG: 'C', NODE_ENV: 'development' })
    const b = await packIn(await workspace('chronolog-pack-other-b-'), { TZ: 'Asia/Tokyo', LANG: 'de_DE.UTF-8', NODE_ENV: 'production' })
    expect(a.entry.pkgRef).toBe(b.entry.pkgRef)
    expect(a.entry.drvRef).toBe(b.entry.drvRef)

    const drv = decodeDerivationNode((await a.cas.get(parseCasRef(a.entry.drvRef!)))!.bytes)
    expect(drv).toMatchObject({ fn: ESBUILD_BUILDER_REF, verifiable: true, profile: 'wasi-cas-v1' })
    expect(drv.inputs.map(i => i.name)).toEqual(['lock', 'src'])
    // No host path leaks into the derivation.
    expect(JSON.stringify(drv)).not.toContain('chronolog-pack-')

    // A verifier with only the CAS inputs re-derives the exact package.
    const sandbox = new QuickJsSandbox()
    try {
      const result = await evaluateDerivation({
        drvRefOrHash: a.entry.drvRef!, cas: b.cas, sandbox, skipMemo: true,
        runners: { 'wasi-cas-v1': { [ESBUILD_BUILDER_REF]: createPinnedBuildRunner() } },
      })
      expect(result.outputRef).toBe(a.entry.pkgRef)
    } finally { sandbox.dispose() }
  }, 60_000)
})
