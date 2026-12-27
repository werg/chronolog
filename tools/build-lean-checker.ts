#!/usr/bin/env node
// Run with --check to rebuild and compare, or --update to replace the artifacts and pins.
// Install the pinned target with rustup target add wasm32-wasip1 --toolchain <channel>.
import { execFileSync } from 'node:child_process'
import console from 'node:console'
import { createHash } from 'node:crypto'
import { readFile, writeFile } from 'node:fs/promises'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import process from 'node:process'

const mode = process.argv[2] ?? '--check'
if (process.argv.length > 3 || !['--check', '--update'].includes(mode)) {
  throw new Error('Usage: node tools/build-lean-checker.ts [--check|--update]')
}

const root = resolve(import.meta.dirname, '..')
const config = await readFile(join(root, 'rust-toolchain.toml'), 'utf8')
const toolchain = /^channel\s*=\s*"(\d+\.\d+\.\d+)"\s*$/m.exec(config)?.[1]
if (!toolchain) throw new Error('Expected an exact Rust release in rust-toolchain.toml')
const programs = [
  { name: 'nanoda-lean4', crate: 'specs/lean/wasi-checker', driver: 'packages/verify/src/lean.ts', constant: 'NANODA_WASM_SHA256' },
  { name: 'lean-program', crate: 'specs/lean/program', driver: 'packages/verify/src/lean-checkers.ts', constant: 'LEAN_PROGRAM_WASM_SHA256' },
  { name: 'lean-second', crate: 'specs/lean/second', driver: 'packages/verify/src/lean-checkers.ts', constant: 'LEAN_SECOND_WASM_SHA256' },
] as const
const cargoHome = join(homedir(), '.cargo')
const cargo = join(cargoHome, 'bin', process.platform === 'win32' ? 'cargo.exe' : 'cargo')
const target = 'wasm32-wasip1'
// Rust embeds dependency and panic locations even in stripped release binaries.
// Use encoded flags so spaces in either prefix survive Cargo argument splitting.
const flags = [
  '--remap-path-prefix=' + root + '=/chronolog',
  '--remap-path-prefix=' + cargoHome + '=/cargo',
]
const env: NodeJS.ProcessEnv = { ...process.env }
for (const key of Object.keys(env)) {
  if (/^(RUSTC|RUSTFLAGS|CARGO_BUILD_|CARGO_PROFILE_|CARGO_TARGET_WASM32_WASIP1_)/.test(key)) delete env[key]
}
for (const { name, crate, driver, constant } of programs) {
  const cwd = join(root, crate), output = join(cwd, 'target'), artifact = join(root, 'packages/verify/wasm', name + '.wasm')
  const source = await readFile(join(root, driver), 'utf8')
  const pin = new RegExp('^export const ' + constant + " = '([a-f0-9]{64})'$", 'm')
  const expected = pin.exec(source)?.[1]
  if (!expected) throw new Error('Missing ' + constant + ' in ' + driver)
  execFileSync(cargo, ['+' + toolchain, 'build', '--locked', '--release', '--target', target, '--target-dir', output], {
    cwd,
    stdio: 'inherit',
    env: {
      ...env,
      CARGO_HOME: cargoHome,
      CARGO_INCREMENTAL: '0',
      CARGO_ENCODED_RUSTFLAGS: flags.join('\x1f'),
      SOURCE_DATE_EPOCH: '0',
    },
  })
  const bytes = await readFile(join(output, target, 'release', name + '.wasm'))
  const digest = createHash('sha256').update(bytes).digest('hex')
  if (mode === '--update') {
    await writeFile(artifact, bytes)
    await writeFile(join(root, driver), source.replace(pin, 'export const ' + constant + " = '" + digest + "'"))
  } else if (digest !== expected || !bytes.equals(await readFile(artifact))) {
    throw new Error(name + '.wasm differs from the committed binary or pin. Built ' + digest
      + ', pinned ' + expected + '. Review the change before running with --update.')
  }
  console.log(name + '.wasm', toolchain, target, digest)
}
