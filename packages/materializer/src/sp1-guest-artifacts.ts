/**
 * Pinned SP1 Hypercube v6.10.0 RV64IM guest artifacts (`tools/build-sp1-guests.mjs`).
 *
 * - `WASI_SP1_BASE_ELF_SHA256`: Mode B base host ELF (`wasi-sp1-base`), stamped per-module in ~1 ms.
 * - `WASI_SP1_REFERENCE_VK`: universal SP1 reference guest (`wasi-sp1-ref`) verifying key; runs any
 *   arbitrary Wasm module under one pinned VK with zero `trustedJetImages` allowlist.
 * - `WASI_SP1_AGGREGATOR_VK`: recursive N-to-1 batch & multi-quantum chain guest (`wasi-sp1-aggregator`) VK.
 * - `WASI_SP1_COMPILER_VK`: proof-carrying Mode B compiler guest (`wasi-sp1-compiler`) VK.
 * - `WASI_SP1_QUANTUM_VK`: real Merkle-paged Wasm continuation quantum guest (`wasi-sp1-quantum`) VK.
 * - `WASI_SP1_QUANTUM_AOT_BASE_ELF_SHA256`: Mode B AOT quantum base host ELF (`wasi-sp1-quantum-aot`),
 *   stamped per-module in ~0.3 ms for native RV64IM AOT multi-quantum proving.
 */
export const WASI_SP1_BASE_ELF_SHA256 = '6080a32874c5b9bbb89e83ca21753ebc60ecc5c9d7cbdc624a065b422b9218b1'
export const WASI_SP1_REFERENCE_ELF_SHA256 = '34575c54f7471a9ec49b916aad6362b945f31dd73b924758d5bdc49aa0f1c5f3'
export const WASI_SP1_REFERENCE_VK = '29512941d33db958e5a6230987ff86212c9d3035126a2d2479eac71feabf261d'
export const WASI_SP1_AGGREGATOR_ELF_SHA256 = '2f9e4562b6d03ec8149cb720d8a87dcf331dacbcab6a57465214decad4505158'
export const WASI_SP1_AGGREGATOR_VK = '2f9d1d17072d8e168fcd3e5a21b14d363653af149beca74cf28c16063f570e0a'
export const WASI_SP1_COMPILER_ELF_SHA256 = '8b2722e005b3c98e494dc2b4c92701b10886f474db82ff3ce6f0f6530ee793aa'
export const WASI_SP1_COMPILER_VK = 'a0ebd3293393e35b568b7311073c9322ba0fcc190bcdfe079118033e5f549c57'
export const WASI_SP1_QUANTUM_ELF_SHA256 = 'd641c9e03eb1e9399a40e6ff3f771417c24577a093b33d77e55c51d52e745d18'
export const WASI_SP1_QUANTUM_VK = '7ed4f31370f48d2a8a008643f00b7d608fcd273b89fea3101dd20479539e8e70'
export const WASI_SP1_QUANTUM_AOT_BASE_ELF_SHA256 = 'ebd8e473c88a4ff7b3fb225bbcfdfa966d078c3f0493983f1c1e9d3ae2e29060'
/** Digest of the SP1 guest sources (`tools/lib/receipt-verifier-inputs.ts`). */
export const WASI_SP1_GUEST_SOURCES_SHA256 = '01a7674c8bbdd205450879acf3886a6538244c6c86d2c9934284eccddea53163'
