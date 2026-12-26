// Reproducibly build the six SP1 Hypercube v6.10.0 RV64IM guests:
//   - wasi-sp1-base        (Mode B base host ELF for 1 ms Wasm->RV64IM stamping)
//   - wasi-sp1-ref         (universal SP1 reference guest: runs any Wasm module under 1 pinned VK)
//   - wasi-sp1-compiler    (proof-carrying Mode B compiler guest under 1 pinned VK)
//   - wasi-sp1-quantum     (Merkle-paged Wasm continuation quantum guest under 1 pinned VK)
//   - wasi-sp1-quantum-aot (Mode B AOT quantum base host ELF for 1 ms AOT quantum stamping)
//   - wasi-sp1-aggregator  (recursive N-to-1 batch & multi-quantum chain guest under 1 pinned VK)
//
// Usage:
//   node tools/build-sp1-guests.ts [--guest base|ref|compiler|quantum|quantum-aot|aggregator|all] [--check]
import { Buffer } from 'node:buffer'
import { spawnSync } from 'node:child_process'
import console from 'node:console'
import { createHash } from 'node:crypto'
import { existsSync } from 'node:fs'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { fileURLToPath, URL } from 'node:url'
import process from 'node:process'

const root = fileURLToPath(new URL('../', import.meta.url))
const sp1Dir = `${root}proofs/wasi/sp1`
const artifactsDir = `${root}proofs/wasi/artifacts/sp1`
const artifactsTsPath = `${root}packages/materializer/src/sp1-guest-artifacts.ts`
const toolchain = process.env.CHRONOLOG_SP1_TOOLCHAIN ?? '+nightly-2026-11-25'
const jobs = process.env.CHRONOLOG_SP1_JOBS ?? '4'

let only = 'all'
let check = false
const argv = process.argv.slice(2)
for (let i = 0; i < argv.length; i++) {
  const arg = argv[i]!
  if (arg === '--check') {
    check = true
  } else if (arg === '--guest') {
    only = argv[++i] ?? ''
  } else if (arg.startsWith('--guest=')) {
    only = arg.slice('--guest='.length)
  } else {
    throw new Error(`Unknown argument ${arg}; expected [--guest base|ref|compiler|quantum|aggregator|all] [--check]`)
  }
}

const GUESTS = [
  { id: 'base', dir: 'guest-base', bin: 'wasi-sp1-base', pinConst: 'WASI_SP1_BASE_ELF_SHA256' },
  { id: 'ref', dir: 'guest-ref', bin: 'wasi-sp1-ref', pinConst: 'WASI_SP1_REFERENCE_ELF_SHA256' },
  { id: 'compiler', dir: 'guest-compiler', bin: 'wasi-sp1-compiler', pinConst: 'WASI_SP1_COMPILER_ELF_SHA256' },
  { id: 'quantum', dir: 'guest-quantum', bin: 'wasi-sp1-quantum', pinConst: 'WASI_SP1_QUANTUM_ELF_SHA256' },
  { id: 'quantum-aot', dir: 'guest-quantum-aot', bin: 'wasi-sp1-quantum-aot', pinConst: 'WASI_SP1_QUANTUM_AOT_BASE_ELF_SHA256' },
  { id: 'aggregator', dir: 'aggregator', bin: 'wasi-sp1-aggregator', pinConst: 'WASI_SP1_AGGREGATOR_ELF_SHA256' },
] as const

const selected = only === 'all' ? GUESTS : GUESTS.filter(g => g.id === only)
if (selected.length === 0) throw new Error(`Unknown --guest ${only}; expected base|ref|compiler|quantum|quantum-aot|aggregator|all`)

/** Parse pinned `WASI_SP1_*` 64-hex constants directly from `packages/materializer/src/sp1-guest-artifacts.ts`. */
function parsePinnedConstants(src: string): Map<string, string> {
  const pins = new Map<string, string>()
  for (const match of src.matchAll(/^export\s+const\s+(WASI_SP1_[A-Z0-9_]+)\s*=\s*['"]([0-9a-f]{64})['"];?\s*$/gm)) {
    if (match[1] && match[2]) pins.set(match[1], match[2])
  }
  return pins
}

let pinnedDigests = new Map<string, string>()
if (check) {
  pinnedDigests = parsePinnedConstants(await readFile(artifactsTsPath, 'utf8'))
  for (const g of selected) {
    if (!pinnedDigests.has(g.pinConst)) {
      throw new Error(`Missing pinned constant ${g.pinConst} in ${artifactsTsPath}`)
    }
  }
}

await mkdir(artifactsDir, { recursive: true })

const defaultCargoBin = process.env.CARGO_HOME
  ? `${process.env.CARGO_HOME}/bin/cargo`
  : `${process.env.HOME ?? ''}/.cargo/bin/cargo`
const cargoBin = process.env.CHRONOLOG_PROOF_CARGO ?? (existsSync(defaultCargoBin) ? defaultCargoBin : 'cargo')
const results: Record<string, { readonly bin: string; readonly path: string; readonly bytes: number; readonly sha256: string; readonly fences: number }> = {}
const mismatches: { readonly label: string; readonly expected: string; readonly actual: string }[] = []

/**
 * SP1 RV64IM is single-threaded and decodes RISC-V `FENCE` (`opcode 0x0f`) as `UNIMP`.
 * `wasmparser` uses `alloc::sync::Arc` internally, emitting `fence rw, rw` around refcount ops.
 * On a single-threaded zkVM with static code, `FENCE` is a pure no-op; replace with `nop` (`0x00000013`).
 */
function stripSingleThreadFences(buf: Buffer): number {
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
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: `${process.env.HOME ?? ''}/.cargo/bin:${process.env.PATH ?? ''}`,
    RUSTC_WRAPPER: `${root}proofs/wasi/scripts/rustc-reproducible.sh`,
    RUSTFLAGS: rustflags,
    CHRONOLOG_EVERY_CRATE: '1',
  }
  const lockedArgs = existsSync(`${cwd}/Cargo.lock`) ? ['--locked'] : []
  const args = [
    toolchain,
    'build',
    ...lockedArgs,
    '-j', jobs,
    '--release',
    '--target', `${cwd}/riscv64im-chronolog-sp1.json`,
    '-Z', 'build-std=core,alloc',
    '-Z', 'build-std-features=compiler-builtins-mem',
    '-Z', 'json-target-spec',
  ]
  console.error(`[build-sp1-guests] building ${g.bin} (${toolchain}${lockedArgs.length > 0 ? ', --locked' : ''})...`)
  const res = spawnSync(cargoBin, args, { cwd, env, stdio: 'inherit' })
  if (res.status !== 0) throw new Error(`Failed building ${g.bin}`)
  const built = `${cwd}/target/riscv64im-chronolog-sp1/release/${g.bin}`
  const dest = `${artifactsDir}/${g.bin}`
  const bytes = Buffer.from(await readFile(built))
  const fences = stripSingleThreadFences(bytes)
  await writeFile(dest, bytes)
  const sha256 = createHash('sha256').update(bytes).digest('hex')
  results[g.id] = { bin: g.bin, path: dest, bytes: bytes.length, sha256, fences }
  if (check) {
    const pinned = pinnedDigests.get(g.pinConst) ?? ''
    if (sha256 !== pinned) {
      mismatches.push({ label: `${g.bin} (${g.pinConst})`, expected: pinned, actual: sha256 })
      console.error(`${g.bin}: ${bytes.length} bytes, fences_stripped=${fences}, sha256 ${sha256} != pinned ${pinned}`)
    } else {
      console.log(`${g.bin}: ${bytes.length} bytes, fences_stripped=${fences}, sha256 ${sha256} (matches ${g.pinConst})`)
    }
  } else {
    console.log(`${g.bin}: ${bytes.length} bytes, fences_stripped=${fences}, sha256 ${sha256}`)
  }
}

if (check) {
  const pinnedSources = pinnedDigests.get('WASI_SP1_GUEST_SOURCES_SHA256')
  if (!pinnedSources) {
    mismatches.push({ label: 'WASI_SP1_GUEST_SOURCES_SHA256', expected: '<present in sp1-guest-artifacts.ts>', actual: '<missing>' })
  } else {
    let sp1GuestSourcesFn: ((repoRoot: string) => string) | null = null
    try {
      const mod = await import('./lib/receipt-verifier-inputs.ts')
      sp1GuestSourcesFn = mod.sp1GuestSources
    } catch {
      console.error('[build-sp1-guests] note: could not import tools/lib/receipt-verifier-inputs.ts directly; verify WASI_SP1_GUEST_SOURCES_SHA256 with `pnpm exec vitest run packages/verify/src/receipt-verifier-pins.test.ts`.')
    }
    if (sp1GuestSourcesFn) {
      const actualSources = sp1GuestSourcesFn(root)
      if (actualSources !== pinnedSources) {
        mismatches.push({ label: 'WASI_SP1_GUEST_SOURCES_SHA256', expected: pinnedSources, actual: actualSources })
      } else {
        console.log(`WASI_SP1_GUEST_SOURCES_SHA256: ${actualSources} (matches)`)
      }
    }
  }

  if (mismatches.length > 0) {
    console.error('\n[build-sp1-guests] --check FAILED: built SP1 guest artifacts do not match pinned constants in packages/materializer/src/sp1-guest-artifacts.ts:')
    for (const m of mismatches) {
      console.error(`  ${m.label}:`)
      console.error(`    expected: ${m.expected}`)
      console.error(`    actual:   ${m.actual}`)
    }
    console.error('Update packages/materializer/src/sp1-guest-artifacts.ts and re-verify with `pnpm exec vitest run packages/verify/src/receipt-verifier-pins.test.ts`.')
    process.exit(1)
  }
  console.log(`[build-sp1-guests] --check PASSED (${selected.length} guest ELF${selected.length === 1 ? '' : 's'} matched pinned SHA-256 digests).`)
}
void results
