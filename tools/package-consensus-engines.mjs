import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import process from 'node:process'
import console from 'node:console'
import { execNpmSync } from './lib/npm-cli.mjs'
import { cargoNotices } from './lib/cargo-notices.mjs'

const root = resolve(import.meta.dirname, '..'), args = process.argv.slice(2)
const flag = args.indexOf('--output')
const output = resolve(flag >= 0 ? args[flag + 1] : join(root, 'artifacts/consensus-engines'))
const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim()
const source = git('rev-parse', 'HEAD'), sourceTree = git('rev-parse', 'HEAD^{tree}')
const artifactRoot = 'packages/materializer/wasm'
const assetNames = ['engine.wasm', 'raft.manifest.json', 'bft.manifest.json']
const deleted = new Set(git('ls-files', '--deleted', '--', 'protocols', 'rust-toolchain.toml').split('\n').filter(Boolean))
const inputs = [...new Set([
  ...git('ls-files', '--cached', '--others', '--exclude-standard', '--', 'protocols', 'rust-toolchain.toml').split('\n').filter(name => name && !deleted.has(name)),
  ...assetNames.map(name => `${artifactRoot}/${name}`),
  'tools/build-protocol-wasm.mjs', 'tools/protocol-cargo.mjs', 'tools/package-consensus-engines.mjs',
  'tools/lib/npm-cli.mjs', 'tools/lib/cargo-notices.mjs', 'docs/CONSENSUS_ENGINES.md', 'package.json', 'pnpm-lock.yaml', 'LICENSE',
])].sort()
const changed = git('status', '--porcelain', '--', ...inputs)
if (changed && !args.includes('--allow-dirty')) throw new Error('Commit consensus engine inputs before packaging')
const digest = bytes => createHash('sha256').update(bytes).digest('hex')
const inputDigests = Object.fromEntries(await Promise.all(inputs.map(async name => [name, digest(await readFile(join(root, name)))])))
await mkdir(output, { recursive: true })
const files = ['engine.wasm'], manifests = {}
const engine = await readFile(join(root, artifactRoot, 'engine.wasm'))
await writeFile(join(output, 'engine.wasm'), engine)
for (const name of ['raft', 'bft']) {
  const encoded = await readFile(join(root, artifactRoot, `${name}.manifest.json`))
  const manifest = JSON.parse(encoded)
  if (manifest.format !== 'chronolog-protocol-engine/v1' || manifest.wire !== 'chronolog-consensus-step/v1' ||
      manifest.artifacts?.['wasm32-wasip1-step'] !== digest(engine)) throw new Error(`Consensus engine artifact mismatch: ${name}`)
  manifests[name] = manifest
  await writeFile(join(output, `${name}.manifest.json`), encoded)
  files.push(`${name}.manifest.json`)
}
await writeFile(join(output, 'README.md'), await readFile(join(root, 'docs/CONSENSUS_ENGINES.md')))
await writeFile(join(output, 'LICENSE'), await readFile(join(root, 'LICENSE')))
await writeFile(join(output, 'THIRD_PARTY_NOTICES.txt'), await cargoNotices(root, 'protocols/Cargo.toml', 'wasm32-wasip1'))
files.push('README.md', 'LICENSE', 'THIRD_PARTY_NOTICES.txt')
const release = args.includes('--release')
if (release && args.includes('--allow-dirty')) throw new Error('Release archives require a clean tree')
const suffix = source.slice(0, 8) + (changed ? '-dirty' : '')
const baseVersion = JSON.parse(await readFile(join(root, 'package.json'), 'utf8')).version
const version = release ? baseVersion : baseVersion + '-g' + suffix
await writeFile(join(output, 'package.json'), JSON.stringify({
  name: '@chronolog/consensus-engines', version, type: 'module', license: 'MIT',
  description: 'Optional pinned Rust Raft and BFT WebAssembly engines for Chronolog',
  repository: { type: 'git', url: 'git+https://github.com/werg/chronolog.git', directory: 'protocols' },
  publishConfig: { access: 'public' },
  exports: { './engine.wasm': './engine.wasm', ...Object.fromEntries(['raft', 'bft'].map(name => [`./${name}.manifest.json`, `./${name}.manifest.json`])) },
  files: [...files, 'provenance.json'],
}, null, 2) + '\n')
if (git('rev-parse', 'HEAD') !== source || git('rev-parse', 'HEAD^{tree}') !== sourceTree ||
    git('status', '--porcelain', '--', ...inputs) !== changed) throw new Error('Consensus engine source changed during packaging')
for (const [name, expected] of Object.entries(inputDigests)) {
  if (digest(await readFile(join(root, name))) !== expected) throw new Error(`Consensus engine input changed: ${name}`)
}
await writeFile(join(output, 'provenance.json'), JSON.stringify({
  format: 'chronolog-consensus-engines-package/v1', repository: 'werg/chronolog', source, sourceTree,
  dirty: Boolean(changed), inputs: inputDigests, manifests,
  sha256: Object.fromEntries(await Promise.all(files.map(async name => [name, digest(await readFile(join(output, name)))]))),
}, null, 2) + '\n')
const packed = JSON.parse(execNpmSync(['pack', '--ignore-scripts', '--json', '--pack-destination', output],
  { cwd: output, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }))[0]
const artifact = join(output, `chronolog-consensus-engines-${suffix}.tgz`)
await rename(join(output, packed.filename), artifact)
console.log(JSON.stringify({ artifact, version, source, sourceTree, dirty: Boolean(changed) }))
