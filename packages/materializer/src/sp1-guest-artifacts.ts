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
export const WASI_SP1_BASE_ELF_SHA256 = '6cc4d70f105599cda738129d5f50cf7d6805e393690ab28d25e25d848908ecc7'
export const WASI_SP1_REFERENCE_ELF_SHA256 = '0e9538aa9b0e296db9bcf6b68fbc3e43245c05a7d470090f70b89079acfcc5a1'
export const WASI_SP1_REFERENCE_VK = '7e6db410a06446597ac9ca3fd64b5e74cb3f3525a6ad1618b7b2be40315a403c'
export const WASI_SP1_AGGREGATOR_ELF_SHA256 = '2f9e4562b6d03ec8149cb720d8a87dcf331dacbcab6a57465214decad4505158'
export const WASI_SP1_AGGREGATOR_VK = '2f9d1d17072d8e168fcd3e5a21b14d363653af149beca74cf28c16063f570e0a'
export const WASI_SP1_COMPILER_ELF_SHA256 = '2cb41ed548f2563e79c52a6aace9e49ae570e6b7b15443cfab4adaf677382feb'
export const WASI_SP1_COMPILER_VK = 'b206c1778ab0094deea41963a8d9dd75cd4f852f58a9e85bd326fb4eac5d0d4a'
export const WASI_SP1_QUANTUM_ELF_SHA256 = '701dd63ca1943b5e4d15fad0ac1e8d691bbe5b29b17dc34fd8bc14337cba2472'
export const WASI_SP1_QUANTUM_VK = '6a4fe56be8386f02238f9f709b404964e31a52262cbb9e7156050f384eec2b56'
export const WASI_SP1_QUANTUM_AOT_BASE_ELF_SHA256 = 'b3b09dee9234736c1ff3dd227546e5421ce34b8857ec947325fd0c3a81a967c8'
/** Digest of the SP1 guest sources (`tools/lib/receipt-verifier-inputs.ts`). */
export const WASI_SP1_GUEST_SOURCES_SHA256 = '26f89f4465fe60b7436440598e12aecb628d1e43754fc897f0544c4b3468cf37'
