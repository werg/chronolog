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
export const WASI_SP1_BASE_ELF_SHA256 = '556718bad4400cfe3d04c91c1c2794e38be234e4ad3dd27a9463e8f21f7ab54c'
export const WASI_SP1_REFERENCE_ELF_SHA256 = '3c8b247e457031d4fc3676e824d6bfadbd227220f3607dc847e21e8289b5bee4'
export const WASI_SP1_REFERENCE_VK = '2724e8575519a02a17010266d2963f42f4029b6b4167555319055d3a0919ae2f'
export const WASI_SP1_AGGREGATOR_ELF_SHA256 = '2f9e4562b6d03ec8149cb720d8a87dcf331dacbcab6a57465214decad4505158'
export const WASI_SP1_AGGREGATOR_VK = '2f9d1d17072d8e168fcd3e5a21b14d363653af149beca74cf28c16063f570e0a'
export const WASI_SP1_COMPILER_ELF_SHA256 = '3220b80f6a29f55e9d4baf93bfd2ba2ebd8f19efd97e522969ff0b24cc82c54a'
export const WASI_SP1_COMPILER_VK = '32c25c38e07a0a3d166a8f1444792f3d1655943c0ea23c74e6574134937c4f42'
export const WASI_SP1_QUANTUM_ELF_SHA256 = 'cf51a1f9f667e91f790a446cc9d6ffadf2081263f9d69f5ddadc7940ce85b555'
export const WASI_SP1_QUANTUM_VK = 'e34a061ea6e41d7dbcb4c31a26f5a44bdde0a35b2b202e3865ed4c386702170e'
export const WASI_SP1_QUANTUM_AOT_BASE_ELF_SHA256 = '6a1c9d1828a8ee87011e22ee77e84dbe677a74d2a0259814c34d34586b137c22'
/** Digest of the SP1 guest sources (`tools/lib/receipt-verifier-inputs.ts`). */
export const WASI_SP1_GUEST_SOURCES_SHA256 = '7ee556cfb36b77fed88e7d3685ef9b81ab70d528c2c6d18a2fbd6c6bd6a345c8'
