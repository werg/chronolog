/**
 * Pure-Wasm SP1 Hypercube `v6.10.0` (`RV64IM`) ELF-to-VK setup computer.
 *
 * Computes the exact bit-for-bit `vk.hash_koalabear()` (64 lowercase hex chars, 8 little-endian
 * canonical KoalaBear `u32` limbs) produced by `SP1LightNode::setup(elf)`, directly inside Node,
 * browsers, or Cloudflare Workers — eliminating any need for a native prover or out-of-band
 * `trustedVkBindings`.
 *
 * The wasm module (`assets/sp1-vk-setup.wasm`, built by `tools/build-sp1-vk-setup.mjs`) is loaded
 * lazily on first use with zero eager startup cost. Runtimes that disallow runtime WebAssembly
 * compilation (Cloudflare Workers / `workerd`) statically import `sp1-vk-setup.wasm` and pass it
 * to `installSp1VkSetupModule` before calling `computeSp1ElfVk`.
 */
import { bytesToHex, compileWasm, instantiateWasm, sha256Sync } from '@chronolog/canonical'
import { HostFaultError } from './sandbox-errors.js'

const MAX_ELF_BYTES = 32 * 1024 * 1024

interface Sp1VkSetupExports extends WebAssembly.Exports {
  readonly memory: WebAssembly.Memory
  readonly chronolog_sp1_vk_alloc: (len: number) => number
  readonly chronolog_sp1_vk_free: (ptr: number, len: number) => void
  readonly chronolog_sp1_elf_vk: (elfPtr: number, elfLen: number, outVk32: number) => number
}

let installedModule: WebAssembly.Module | null = null
let compiledModule: WebAssembly.Module | null = null
let loadingModule: Promise<WebAssembly.Module> | null = null

function validateSp1VkSetupModule(mod: WebAssembly.Module): void {
  if (WebAssembly.Module.imports(mod).length !== 0) {
    throw new Error('SP1_VK_SETUP_AMBIENT_IMPORTS')
  }
  const actualExports = new Map(WebAssembly.Module.exports(mod).map(item => [item.name, item.kind]))
  const requiredExports: Readonly<Record<string, 'function' | 'table' | 'memory' | 'global'>> = {
    memory: 'memory',
    chronolog_sp1_vk_alloc: 'function',
    chronolog_sp1_vk_free: 'function',
    chronolog_sp1_elf_vk: 'function',
  }
  for (const [name, kind] of Object.entries(requiredExports)) {
    if (actualExports.get(name) !== kind) {
      throw new Error(`SP1_VK_SETUP_ABI_INVALID: missing ${name} (${kind})`)
    }
  }
}

/**
 * Install a statically compiled `sp1-vk-setup.wasm` module (required on runtimes such as
 * Cloudflare Workers / `workerd` that prohibit dynamic `WebAssembly.compile`).
 */
export function installSp1VkSetupModule(mod: WebAssembly.Module): void {
  validateSp1VkSetupModule(mod)
  installedModule = mod
  compiledModule = mod
}

async function loadSp1VkSetupBytes(): Promise<Uint8Array> {
  const url = new URL('../assets/sp1-vk-setup.wasm', import.meta.url)
  if (url.protocol === 'file:') {
    const fsSpecifier = 'node:fs/promises'
    const fs = await import(/* @vite-ignore */ fsSpecifier) as {
      readonly readFile: (path: URL) => Promise<Uint8Array>
    }
    const buf = await fs.readFile(url)
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
  }
  const fetchFn = globalThis.fetch
  if (typeof fetchFn !== 'function') {
    throw new Error('SP1_VK_SETUP_FETCH_UNAVAILABLE: call installSp1VkSetupModule(mod) in this runtime')
  }
  const res = await fetchFn(url)
  if (!res.ok) {
    throw new Error(`SP1_VK_SETUP_FETCH_FAILED: HTTP ${res.status}`)
  }
  return new Uint8Array(await res.arrayBuffer())
}

async function getSp1VkSetupModule(): Promise<WebAssembly.Module> {
  if (installedModule !== null) return installedModule
  if (compiledModule !== null) return compiledModule
  loadingModule ??= (async () => {
    try {
      const bytes = await loadSp1VkSetupBytes()
      const mod = await compileWasm(bytes, 'sp1-vk-setup', { cacheCode: true })
      validateSp1VkSetupModule(mod)
      compiledModule = mod
      return mod
    } catch (cause) {
      throw new HostFaultError('SP1_VK_SETUP: failed to load sp1-vk-setup.wasm', { cause })
    } finally {
      loadingModule = null
    }
  })()
  return loadingModule
}

/**
 * Compute the exact 64-hex SP1 Hypercube `v6.10.0` verifying key hash (`vk.hash_koalabear()`,
 * 8 little-endian KoalaBear limbs) directly from an RV64IM ELF binary using pure WebAssembly.
 *
 * Uses a fresh isolated `WebAssembly.Instance` per call so linear memory (~20–64 MiB during the
 * 2^23 RS-codeword Merkle commitment) is released immediately after returning.
 */
export async function computeSp1ElfVk(elf: Uint8Array): Promise<string> {
  if (!(elf instanceof Uint8Array) || elf.byteLength === 0 || elf.byteLength > MAX_ELF_BYTES) {
    throw new Error('SP1_VK_SETUP_ELF_INVALID: ELF bytes empty or exceed 32 MiB')
  }
  const mod = await getSp1VkSetupModule()
  // Copy caller bytes so shared buffers cannot mutate mid-setup.
  const ownedElf = Uint8Array.from(elf)
  const exports = instantiateWasm(mod).exports as unknown as Sp1VkSetupExports
  const elfPtr = exports.chronolog_sp1_vk_alloc(ownedElf.byteLength)
  const outPtr = exports.chronolog_sp1_vk_alloc(32)
  if (elfPtr === 0 || outPtr === 0) {
    throw new HostFaultError('SP1_VK_SETUP: wasm allocation failed')
  }
  try {
    new Uint8Array(exports.memory.buffer, elfPtr, ownedElf.byteLength).set(ownedElf)
    const ok = exports.chronolog_sp1_elf_vk(elfPtr, ownedElf.byteLength, outPtr)
    if (ok !== 1) {
      throw new Error('SP1_VK_SETUP_ELF_INVALID: failed to parse or compute SP1 VK for ELF')
    }
    const vkBytes = new Uint8Array(exports.memory.buffer, outPtr, 32).slice()
    return bytesToHex(vkBytes)
  } finally {
    exports.chronolog_sp1_vk_free(elfPtr, ownedElf.byteLength)
    exports.chronolog_sp1_vk_free(outPtr, 32)
  }
}

/**
 * Compute both `stampedElfSha256` and the exact SP1 verifying key `vkHash` directly from a
 * stamped RV64IM ELF binary, returning a ready-to-use `trustedVkBindings` map for
 * `verifyWasiProcessProof` / `adoptWasiProcessProof` without any external native prover.
 */
export async function deriveTrustedVkBindingFromElf(stampedElf: Uint8Array): Promise<{
  readonly stampedElfSha256: string
  readonly vkHash: string
  readonly bindings: ReadonlyMap<string, string>
}> {
  const stampedElfSha256 = bytesToHex(sha256Sync(stampedElf))
  const vkHash = await computeSp1ElfVk(stampedElf)
  const bindings: ReadonlyMap<string, string> = new Map([[stampedElfSha256, vkHash]])
  return { stampedElfSha256, vkHash, bindings }
}
