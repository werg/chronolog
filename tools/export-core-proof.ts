#!/usr/bin/env node
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import { execFileSync } from 'node:child_process'
import console from 'node:console'
import { readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { ownedTempDir } from './lib/owned-temp.ts'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const directory = join(root, 'specs/lean')
const mode = process.argv[2]
if (process.argv.length > 3 || (mode !== undefined && mode !== '--check' && mode !== '--inventory')) {
  throw new Error('Usage: node tools/export-core-proof.ts [--check | --inventory]')
}

interface LeanExportModule {
  readonly name: string
  readonly target: string
  readonly namespace: string
  readonly cwd: string
  readonly constants: readonly string[]
}

// Preserve each fixture's original module root. Lean derives internal names from
// the path relative to its working directory, which affects the export bytes.
const modules: readonly LeanExportModule[] = [
  { name: 'ChronologCore', target: 'chronolog-core.export', namespace: 'Chronolog.Core', cwd: root, constants: [] },
  ...[1, 2].map(version => ({
    name: `LedgerProofV${version}`,
    target: `ledger-v${version}.export`,
    namespace: 'Chronolog.Verified.ledger',
    cwd: directory,
    constants: ['contractHash', 'bodyHash'],
  })),
  { name: 'WasmNativeMemory', target: 'wasm-native-memory.export', namespace: 'Chronolog.WasmNative', cwd: directory, constants: [] },
]
const registered = new Set(modules.flatMap(m => [`${m.name}.lean`, m.target]))
for (const file of await readdir(directory)) {
  if (/\.(lean|export)$/u.test(file) && !registered.has(file)) throw new Error(`Unregistered Lean fixture: ${file}`)
}

// Both leanexport and the independent WASI checker require every named theorem.
// A fresh theorem must never depend on someone updating a second list by hand.
const inventory: Record<string, string[]> = {}
for (const mod of modules) {
  const source = await readFile(join(directory, `${mod.name}.lean`), 'utf8')
  const declarations = source.matchAll(/^\s*(?:@\[[^\]]+\]\s*)?(?:theorem|lemma)\s+([^\s:({]+)/gmu)
  const names = [...declarations].map(match => `${mod.namespace}.${match[1]}`)
  if (!names.length || names.length !== new Set(names).size) throw new Error(`Missing or duplicate theorems in ${mod.name}`)
  inventory[mod.target] = names
}

if (mode === '--inventory') {
  console.log(JSON.stringify(inventory))
} else {
  const checking = mode === '--check'
  const prefix = execFileSync('lean', ['--print-prefix'], { encoding: 'utf8' }).trim()
  const work = ownedTempDir('chronolog-lean-export-')
  try {
    for (const { name, target, namespace, cwd, constants } of modules) {
      const source = join(directory, `${name}.lean`)
      // The existing core uses a deprecated Lean alias. Fail on proof warnings
      // (including sorry) without renumbering every subsequent exported term.
      execFileSync('lean', ['-DwarningAsError=true', '-Dlinter.deprecated=false', '-o', join(work, `${name}.olean`), source], {
        cwd,
        stdio: 'inherit',
      })
      const names = inventory[target] ?? []
      const roots = [...constants.map(c => `${namespace}.${c}`), ...names]
      const bytes = execFileSync(join(prefix, 'bin/leanexport'), [name, '--', ...roots], {
        cwd,
        env: { ...process.env, LEAN_PATH: work },
        maxBuffer: 32 * 1024 * 1024,
      })
      const headerJson = JSON.parse(bytes.subarray(0, bytes.indexOf(10)).toString('utf8')) as {
        meta?: { lean?: { version?: string }; format?: { version?: string } }
      }
      const metadata = headerJson.meta
      if (metadata?.lean?.version !== '4.36.0' || metadata?.format?.version !== '3.1.0') {
        throw new Error('Pinned Lean 4.36.0 / export 3.1.0 required')
      }
      const path = join(directory, target)
      if (checking) {
        if (!bytes.equals(await readFile(path))) throw new Error(`${target} is stale. Run pnpm export:lean`)
      } else await writeFile(path, bytes)
      const label = name === 'ChronologCore' ? 'core' : name
      console.log(`${checking ? 'Verified' : 'Exported'} ${names.length} ${label} theorems (${bytes.length} bytes)`)
    }
  } finally {
    await rm(work, { recursive: true, force: true })
  }
}
