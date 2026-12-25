/**
 * Pinned SP1 Hypercube v6.10.0 RV64IM guest artifacts (`tools/build-sp1-guests.mjs`).
 *
 * - `WASI_SP1_BASE_ELF_SHA256`: Mode B base host ELF (`wasi-sp1-base`), stamped per-module in ~1 ms.
 * - `WASI_SP1_REFERENCE_VK`: universal SP1 reference guest (`wasi-sp1-ref`) verifying key; runs any
 *   arbitrary Wasm module under one pinned VK with zero `trustedJetImages` allowlist.
 * - `WASI_SP1_AGGREGATOR_VK`: recursive N-to-1 batch & multi-quantum chain guest (`wasi-sp1-aggregator`) VK.
 * - `WASI_SP1_COMPILER_VK`: proof-carrying Mode B compiler guest (`wasi-sp1-compiler`) VK.
 * - `WASI_SP1_QUANTUM_VK`: real Merkle-paged Wasm continuation quantum guest (`wasi-sp1-quantum`) VK.
 */
export const WASI_SP1_BASE_ELF_SHA256 = '5b9ef3521293627a713793a0601c25084e6251c638660fce8f46e1ea5966e4f5'
export const WASI_SP1_REFERENCE_ELF_SHA256 = 'd807ba5d74e74893e47aede69839a7d9914157d0d0e5111d302cfb5d72b3910f'
export const WASI_SP1_REFERENCE_VK = '167b5842930315125e7a486701aaa23aeb3ae41d313af013641d523b1b9bf46b'
export const WASI_SP1_AGGREGATOR_ELF_SHA256 = '69d76eaa5399c40755875b035d7168ce6ceb2c613292ae7676a7c409fe7c4292'
export const WASI_SP1_AGGREGATOR_VK = '2f9d1d17072d8e168fcd3e5a21b14d363653af149beca74cf28c16063f570e0a'
export const WASI_SP1_COMPILER_ELF_SHA256 = '3941f4dd3ebc2972a91f20727484a0462e90a912563721e22ceab5748ca2df93'
export const WASI_SP1_COMPILER_VK = '14e1e157aeec2f11fdd5a632bcacc91734d52927bf3fcc73695ee50e3e38d06b'
export const WASI_SP1_QUANTUM_ELF_SHA256 = '5b15279862565bbec9f5c7e5468ef41c13ff1e38955df86fd52f6db20acb04f4'
export const WASI_SP1_QUANTUM_VK = '5fd58739bd0dc61cfb96a166b5336876a1332412df2ec65d7146b3184254c841'
/** Digest of the SP1 guest sources (`tools/lib/receipt-verifier-inputs.ts`). */
export const WASI_SP1_GUEST_SOURCES_SHA256 = '82d8b3fa2de0364a6de5d3b16246fdc3f05d654dc78f005936d3a51bb5e361d3'
