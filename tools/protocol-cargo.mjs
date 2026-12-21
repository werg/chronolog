#!/usr/bin/env node
// System cargo may bypass rustup entirely. Resolve the one checked-in toolchain pin
// explicitly so root-invoked builds and CI cannot silently use a different compiler.
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs'
import { existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import process from 'node:process'
import console from 'node:console'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const configuration = readFileSync(join(root, 'rust-toolchain.toml'), 'utf8')
const toolchain = /^channel\s*=\s*"([^"]+)"\s*$/m.exec(configuration)?.[1]
if (!toolchain || !/^\d+\.\d+\.\d+$/.test(toolchain)) throw new Error('An exact release channel is required in rust-toolchain.toml')
const localRustup = join(process.env.CARGO_HOME ?? join(homedir(), '.cargo'), 'bin', process.platform === 'win32' ? 'rustup.exe' : 'rustup')
const rustup = existsSync(localRustup) ? localRustup : 'rustup'
const result = spawnSync(rustup, ['run', toolchain, 'cargo', ...process.argv.slice(2)], { cwd: root, stdio: 'inherit' })
if (result.error) {
  console.error('Install rustup and the compiler pinned in rust-toolchain.toml:', result.error.message)
  process.exitCode = 1
} else if (result.signal) {
  console.error('Pinned Cargo process terminated by', result.signal)
  process.exitCode = 1
} else {
  process.exitCode = result.status ?? 1
}
