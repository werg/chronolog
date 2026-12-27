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
export const WASI_SP1_BASE_ELF_SHA256 = '71e93f77b46aecb89c3e1352a38e4d84e6e3e5d804646c4e993b76f3eba70af5'
export const WASI_SP1_REFERENCE_ELF_SHA256 = 'c4133cfa16d6f326b55e194c70287934b1df74270b28f3b9b4e8d32585255e3b'
export const WASI_SP1_REFERENCE_VK = '28f6ac7ad1a05f5096ff251a21a35578ee22605f7f4b4e3310c850665acaee13'
export const WASI_SP1_AGGREGATOR_ELF_SHA256 = '2f9e4562b6d03ec8149cb720d8a87dcf331dacbcab6a57465214decad4505158'
export const WASI_SP1_AGGREGATOR_VK = '2f9d1d17072d8e168fcd3e5a21b14d363653af149beca74cf28c16063f570e0a'
export const WASI_SP1_COMPILER_ELF_SHA256 = 'ae80461ca1d1eb6afd0a57a20d3ce119d83a7cf8b0069258a746ce0aebc62775'
export const WASI_SP1_COMPILER_VK = 'bd62ce64127a6c526d6c1c1e29cd4569c8e5673dc68b1348f5346447f424d81f'
export const WASI_SP1_QUANTUM_ELF_SHA256 = 'cf51a1f9f667e91f790a446cc9d6ffadf2081263f9d69f5ddadc7940ce85b555'
export const WASI_SP1_QUANTUM_VK = 'e34a061ea6e41d7dbcb4c31a26f5a44bdde0a35b2b202e3865ed4c386702170e'
export const WASI_SP1_QUANTUM_AOT_BASE_ELF_SHA256 = '7b93b5956021686de775eb352fe57032987c6322a764b286fe523ac9a244c8e2'
/** Digest of the SP1 guest sources (`tools/lib/receipt-verifier-inputs.ts`). */
export const WASI_SP1_GUEST_SOURCES_SHA256 = '7ea6fa37681430f039718d6911071a1b479470eb71e539c00405886bdb92cc05'
