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
export const WASI_SP1_BASE_ELF_SHA256 = 'e417b84dcf16a837d2aa8755f9ede0da704ce926dd3bf37df3e6d58f3615ea8b'
export const WASI_SP1_REFERENCE_ELF_SHA256 = '12b1ade4c574b207bdcb6d9514851ebaf7dc3e8672b815c769288e5584fafd3f'
export const WASI_SP1_REFERENCE_VK = '8a1b5b5c7598e6468ea2d77267cf2246836bf30d400a3e0770d4355457261319'
export const WASI_SP1_AGGREGATOR_ELF_SHA256 = '3d931b1d66f35cc9c361abfe7416e255707beceac2ed06630af67e1938852c7a'
export const WASI_SP1_AGGREGATOR_VK = '2f9d1d17072d8e168fcd3e5a21b14d363653af149beca74cf28c16063f570e0a'
export const WASI_SP1_COMPILER_ELF_SHA256 = '10d1e31cacd93a1b703778e1f757ec7777dab48c6d62e8260d0698aa0e14c754'
export const WASI_SP1_COMPILER_VK = '3bf8386de95876665952b83a1d908c67604d40415c0e910f9ae7c6507485a272'
export const WASI_SP1_QUANTUM_ELF_SHA256 = '14bb8f2826a2097b55cdc2b2981c9ab46cd6cf644d8af0ca9996b53e94dbaa7a'
export const WASI_SP1_QUANTUM_VK = '87a036134c9dc847bf37f5614dde051a04c011277a6d63678e2695339bf7750e'
export const WASI_SP1_QUANTUM_AOT_BASE_ELF_SHA256 = 'e628d9d1cdfe8eb76e2730e9adae200fd907d7e88171905a949e03bd4634587e'
/** Digest of the SP1 guest sources (`tools/lib/receipt-verifier-inputs.ts`). */
export const WASI_SP1_GUEST_SOURCES_SHA256 = '494cbc8182a011b77f7b1c97ecc12419ba171a9a1f5866a54783fbe307cbf0fe'
