// Reproducibly build the five SP1 Hypercube v6.10.0 RV64IM guests:
//   - wasi-sp1-base       (Mode B base host ELF for 1 ms Wasm->RV64IM stamping)
//   - wasi-sp1-ref        (universal SP1 reference guest: runs any Wasm module under 1 pinned VK)
//   - wasi-sp1-compiler   (proof-carrying Mode B compiler guest under 1 pinned VK)
//   - wasi-sp1-quantum    (Merkle-paged Wasm continuation quantum guest under 1 pinned VK)
//   - wasi-sp1-aggregator (recursive N-to-1 batch & multi-quantum chain guest under 1 pinned VK)
//
// Usage:
//   node tools/build-sp1-guests.mjs [--guest base|ref|compiler|quantum|aggregator|all]
import { Buffer } from 'node:buffer'
import { spawnSync } from 'node:child_process'
import console from 'node:console'
import { createHash } from 'node:crypto'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { fileURLToPath, URL } from 'node:url'
import process from 'node:process'

const root = fileURLToPath(new URL('../', import.meta.url))
const sp1Dir = `${root}proofs/wasi/sp1`
const artifactsDir = `${root}proofs/wasi/artifacts/sp1`
const toolchain = process.env.CHRONOLOG_SP1_TOOLCHAIN ?? '+nightly-2026-11-25'
const jobs = process.env.CHRONOLOG_SP1_JOBS ?? '4'
const argIdx = process.argv.indexOf('--guest')
const only = argIdx >= 0 ? process.argv[argIdx + 1] : 'all'

const GUESTS = [
  { id: 'base', dir: 'guest-base', bin: 'wasi-sp1-base' },
  { id: 'ref', dir: 'guest-ref', bin: 'wasi-sp1-ref' },
  { id: 'compiler', dir: 'guest-compiler', bin: 'wasi-sp1-compiler' },
  { id: 'quantum', dir: 'guest-quantum', bin: 'wasi-sp1-quantum' },
  { id: 'aggregator', dir: 'aggregator', bin: 'wasi-sp1-aggregator' },
]

const selected = only === 'all' ? GUESTS : GUESTS.filter(g => g.id === only)
if (selected.length === 0) throw new Error(`Unknown --guest ${only}; expected base|ref|compiler|quantum|aggregator|all`)

await mkdir(artifactsDir, { recursive: true })

const cargoBin = process.env.CHRONOLOG_PROOF_CARGO ?? `${process.env.HOME}/.cargo/bin/cargo`
const results = {}

/**
 * SP1 RV64IM is single-threaded and decodes RISC-V `FENCE` (`opcode 0x0f`) as `UNIMP`.
 * `wasmparser` uses `alloc::sync::Arc` internally, emitting `fence rw, rw` around refcount ops.
 * On a single-threaded zkVM with static code, `FENCE` is a pure no-op; replace with `nop` (`0x00000013`).
 */
function stripSingleThreadFences(buf) {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
  const phoff = Number(view.getBigUint64(32, true))
  const phentsize = view.getUint16(54, true)
  const phnum = view.getUint16(56, true)
  let replaced = 0
  for (let i = 0; i < phnum; i++) {
    const base = phoff + i * phentsize
    const pType = view.getUint32(base, true)
    const pFlags = view.getUint32(base + 4, true)
    if (pType !== 1 || (pFlags & 1) === 0) continue // PT_LOAD with PF_X
    const pOff = Number(view.getBigUint64(base + 8, true))
    const pFilesz = Number(view.getBigUint64(base + 32, true))
    for (let off = 0; off + 4 <= pFilesz; off += 4) {
      const insn = view.getUint32(pOff + off, true)
      if ((insn & 0x7f) === 0x0f) {
        view.setUint32(pOff + off, 0x00000013, true) // addi x0, x0, 0 (nop)
        replaced++
      }
    }
  }
  return replaced
}

for (const g of selected) {
  const cwd = `${sp1Dir}/${g.dir}`
  const rustflags = [
    `-C link-arg=-T${cwd}/memory.x`,
    '-C target-feature=+m',
    '-C relocation-model=static',
    '-C force-frame-pointers=no',
    // Their names have ids that no one needs
    '-C strip=symbols',
  ].join(' ')
  const env = {
    ...process.env,
    PATH: `${process.env.HOME}/.cargo/bin:${process.env.PATH ?? ''}`,
    RUSTC_WRAPPER: `${root}proofs/wasi/scripts/rustc-reproducible.sh`,
    RUSTFLAGS: rustflags,
    CHRONOLOG_EVERY_CRATE: '1',
  }
  const args = [
    toolchain,
    'build',
    '-j', jobs,
    '--release',
    '--target', `${cwd}/riscv64im-chronolog-sp1.json`,
    '-Z', 'build-std=core,alloc',
    '-Z', 'build-std-features=compiler-builtins-mem',
    '-Z', 'json-target-spec',
  ]
  console.error(`[build-sp1-guests] building ${g.bin} (${toolchain})...`)
  const res = spawnSync(cargoBin, args, { cwd, env, stdio: 'inherit' })
  if (res.status !== 0) throw new Error(`Failed building ${g.bin}`)
  const built = `${cwd}/target/riscv64im-chronolog-sp1/release/${g.bin}`
  const dest = `${artifactsDir}/${g.bin}`
  const bytes = Buffer.from(await readFile(built))
  const fences = stripSingleThreadFences(bytes)
  await writeFile(dest, bytes)
  const sha256 = createHash('sha256').update(bytes).digest('hex')
  results[g.id] = { bin: g.bin, path: dest, bytes: bytes.length, sha256, fences }
  console.log(`${g.bin}: ${bytes.length} bytes, fences_stripped=${fences}, sha256 ${sha256}`)
}
