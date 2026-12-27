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
export const WASI_SP1_BASE_ELF_SHA256 = 'db7fee27969a96d7026a9497bdc4c4871d2200852653d797bf695b89537d764f'
export const WASI_SP1_REFERENCE_ELF_SHA256 = 'a54f00c329f06233c1e4fd94a0e8bf4df11e0c37d9606d72135d9d3ee63ba15a'
export const WASI_SP1_REFERENCE_VK = '0501bd3608a01517a129a83806da9c6217967949c27dca6801e55a38d3d1861f'
export const WASI_SP1_AGGREGATOR_ELF_SHA256 = '2f9e4562b6d03ec8149cb720d8a87dcf331dacbcab6a57465214decad4505158'
export const WASI_SP1_AGGREGATOR_VK = '2f9d1d17072d8e168fcd3e5a21b14d363653af149beca74cf28c16063f570e0a'
export const WASI_SP1_COMPILER_ELF_SHA256 = 'ae80461ca1d1eb6afd0a57a20d3ce119d83a7cf8b0069258a746ce0aebc62775'
export const WASI_SP1_COMPILER_VK = 'bd62ce64127a6c526d6c1c1e29cd4569c8e5673dc68b1348f5346447f424d81f'
export const WASI_SP1_QUANTUM_ELF_SHA256 = 'cf51a1f9f667e91f790a446cc9d6ffadf2081263f9d69f5ddadc7940ce85b555'
export const WASI_SP1_QUANTUM_VK = 'e34a061ea6e41d7dbcb4c31a26f5a44bdde0a35b2b202e3865ed4c386702170e'
export const WASI_SP1_QUANTUM_AOT_BASE_ELF_SHA256 = '7b93b5956021686de775eb352fe57032987c6322a764b286fe523ac9a244c8e2'
/** Digest of the SP1 guest sources (`tools/lib/receipt-verifier-inputs.ts`). */
export const WASI_SP1_GUEST_SOURCES_SHA256 = 'f170bd52ffe79e06c6e5d4907b3b3b90df69cee510f15c5e485f2516935f7a7b'
