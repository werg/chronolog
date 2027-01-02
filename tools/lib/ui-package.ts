import type { StandalonePackageSpec } from './package-builder.ts'
import { execFileSync, spawnSync } from 'node:child_process'
import console from 'node:console'
import { readdirSync, readFileSync } from 'node:fs'
import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { cargoNotices } from './cargo-notices.ts'
import { execNpmSync } from './npm-cli.ts'
import { LEAN_CHECKER_MANIFESTS } from './wasm-artifacts.ts'

const root = resolve(import.meta.dirname, '../..'), home = 'packages/ui'
const manifest = JSON.parse(readFileSync(join(root, home, 'package.json'), 'utf8')) as { readonly version: string; readonly exports: Readonly<Record<string, string>>; readonly dependencies: Readonly<Record<string, string>> }
/** What it has beside Chronolog. One Chronolog has to be in a page, so that is a peer. */
const dependencies = Object.fromEntries(Object.entries(manifest.dependencies).filter(([name]) => !name.startsWith('@chronolog/')))
const files = (folder: string): string[] => readdirSync(join(root, home, folder), { withFileTypes: true }).flatMap(f => (f.name === 'out' || f.name.startsWith('.') ? [] : f.isDirectory() ? files(`${folder}/${f.name}`) : [`${folder}/${f.name}`]))
const copied = (src: string, dest = src.replace(/^src\//u, 'dist/')) => ({ src: `${home}/${src}`, dest })
const LEAN = '@chronolog/ui/lean'
/** Every module that the package exports as source, and the page of `try`, which `build` alone loads: one list, so that nothing exported is left out of what is published. */
const NAMES = [...Object.values(manifest.exports).filter(path => path.endsWith('.ts')).map(path => path.replace(/^\.\/src\/|\.ts$/gu, '')), 'try-page']

/** Runs in the folder where the package is installed. */
const node = (dir: string, code: string): string => execFileSync(process.execPath, ['--input-type=module', '-e', code], { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] })

export const UI_PACKAGE: StandalonePackageSpec = {
  name: '@chronolog/ui',
  slug: 'chronolog-ui',
  description: 'Apps written and proved in Lean, with Material UI and Radix UI: a log takes a version only with its proof, and a Guard beside the key sends only what stood where somebody acted',
  repositoryDirectory: home,
  workspacePackageJson: `${home}/package.json`,
  readmePath: `${home}/README.md`,
  entries: Object.fromEntries(NAMES.map(name => [name, `${home}/src/${name}.ts`])),
  innerEntries: ['try-page'],
  binEntries: { bin: `${home}/src/bin.ts` },
  bin: { 'chronolog-ui': './dist/bin.mjs' },
  portableEntries: NAMES.filter(name => !['lean', 'build', 'cli', 'testing'].includes(name)),
  externals: Object.keys({ ...dependencies, '@chronolog/peer-session': '' }).flatMap(name => [name, `${name}/*`]),
  allowedTypeImports: ['react', 'react/jsx-runtime', '@mui/material', 'esbuild', ...['', '/kernel', '/log-service', '/canonical', '/approval'].map(path => `@chronolog/peer-session${path}`)],
  dependencies,
  peerDependencies: { '@chronolog/peer-session': `^${manifest.version}` },
  assets: [
    ...files('lean').map(file => copied(file)), ...files('src/tendriller/types').map(file => copied(file)), copied('src/web/style.css'), copied('wasm/guard.wasm'),
    // Where `lean-checkers.ts` of verify looks for them: beside `dist`
    ...['lean-program', 'lean-second'].map(name => ({ src: `packages/verify/wasm/${name}.wasm`, dest: `wasm/${name}.wasm` })),
  ],
  extraExports: { './style.css': './dist/web/style.css', './package.json': './package.json' },
  extraInputs: ['tools/lib/ui-package.ts', 'tools/lib/cargo-notices.ts', ...LEAN_CHECKER_MANIFESTS.flatMap(manifest => [manifest, manifest.replace(/toml$/u, 'lock')])],
  // What the two proof checkers are built of
  extraNotices: async at => (await Promise.all(LEAN_CHECKER_MANIFESTS.map(async manifest => `\n${await cargoNotices(at, manifest, 'wasm32-wasip1')}`))).join(''),
  keywords: ['chronolog', 'lean', 'proofs', 'ui', 'react'],
  /** From the packed files alone: the apps are built and checked in a folder that only has this package and Chronolog. */
  async smokeTest(dir) {
    const session = join(dir, 'session')
    execFileSync(process.execPath, ['tools/package-peer-session.ts', '--allow-dirty', '--output', session], { cwd: root, stdio: ['ignore', 'pipe', 'inherit'] })
    const tarball = (await readdir(session)).find(name => name.endsWith('.tgz'))!
    execNpmSync(['install', '--ignore-scripts', '--no-audit', '--no-fund', '--prefer-offline', '--legacy-peer-deps', join(session, tarball)], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] })
    // An app whose program is there already, with the proof that a log asks for
    for (const name of ['Stars.program.gz', 'Stars.spec.json.gz', 'Stars.release']) await writeFile(join(dir, name), await readFile(join(root, home, 'fixtures', name)))
    console.log(node(dir, `
      import assert from 'node:assert/strict'
      import { readFile } from 'node:fs/promises'
      import { gunzipSync } from 'node:zlib'
      import { buildForTendriller, buildTry } from '@chronolog/ui/build'
      import { check } from '@chronolog/ui/check'
      import { checkers } from '@chronolog/ui/lean'
      import { defaultProvedGuardWasm } from '@chronolog/ui/guard-wasm'
      const [program, spec] = await Promise.all(['Stars.program.gz', 'Stars.spec.json.gz'].map(async name => gunzipSync(await readFile(name)))), release = await readFile('Stars.release')
      assert.deepEqual(Buffer.from(await check(await checkers(), release, spec)), program)
      defaultProvedGuardWasm()
      const files = await buildTry({ program: program.toString(), module: 'Stars', title: 'Stars', release: { spec, release } })
      assert(files['worker.mjs'].length > 1e6 && files['page.mjs'].length > 1e4 && Object.keys(files).some(name => name.startsWith('tab-')) && files['wasm/quickjs.wasm'].length > 1e5)
      const page = await buildForTendriller()
      for (const name of ['worker.js', 'owner.js', 'tab.js', 'worker.d.ts', 'guard.wasm', 'lean-program.wasm', 'lean-second.wasm']) assert(page[name], name)
      console.log('ui: a release is checked and a page is built from the packed files')
    `).trim())
    if (spawnSync('lake', ['--version']).status !== 0) { console.warn('ui: NOT TESTED without Lean: writing an app over the packed library'); return }
    // Somebody's own app, in a folder of theirs
    const app = join(dir, 'app'), stars = await readFile(join(dir, 'node_modules', LEAN, 'Stars.lean'), 'utf8')
    await mkdir(app)
    await writeFile(join(app, 'lean-toolchain'), await readFile(join(dir, 'node_modules', LEAN, 'lean-toolchain')))
    await writeFile(join(app, 'lakefile.toml'), `name = "app"\ndefaultTargets = ["Mine"]\n\n[[require]]\nname = "ui"\npath = "../node_modules/${LEAN}"\n\n[[lean_lib]]\nname = "Mine"\n`)
    await writeFile(join(app, 'Mine.lean'), stars.replaceAll(/\bStars\b/gu, 'Mine'))
    process.stdout.write(execFileSync(process.execPath, ['../node_modules/@chronolog/ui/dist/bin.mjs', 'all', 'Mine'], { cwd: app, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] }))
    console.log('ui: an app over the packed library is built, and both kernels take its proof')
  },
}
