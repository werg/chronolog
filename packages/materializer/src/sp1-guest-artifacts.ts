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
export const WASI_SP1_BASE_ELF_SHA256 = 'ab6828e26304b5ef6e94f442430ec72c92d6f331ef8209368e3c6ded661db640'
export const WASI_SP1_REFERENCE_ELF_SHA256 = '8bb3a513201ef700dee2d1bbdc05582a376f4d0aa05e382e6f8d2dd58f7599c0'
export const WASI_SP1_REFERENCE_VK = 'e5564d069676770ef3c5b51f6fb4b043b2988911cfa58b39ae3cb407f4f56d20'
export const WASI_SP1_AGGREGATOR_ELF_SHA256 = '3d931b1d66f35cc9c361abfe7416e255707beceac2ed06630af67e1938852c7a'
export const WASI_SP1_AGGREGATOR_VK = '2f9d1d17072d8e168fcd3e5a21b14d363653af149beca74cf28c16063f570e0a'
export const WASI_SP1_COMPILER_ELF_SHA256 = '1513b4edab86c10c24e998474f4fb6b4f0804dd1da9521e379bf335dd42a8757'
export const WASI_SP1_COMPILER_VK = 'ae2e0450156be716f01080201e37d60ad3cdd57d87658e29fa15cd3a924c2970'
export const WASI_SP1_QUANTUM_ELF_SHA256 = '221266cf80ebbe23de6cc2d6443fab082e7ddb5b3bb462d2eeb6f0d133b87b28'
export const WASI_SP1_QUANTUM_VK = '7489fb2a5bfeb80c4b0388309d3d231cab29137badfad13a65ed8e39b9626d64'
/** Digest of the SP1 guest sources (`tools/lib/receipt-verifier-inputs.ts`). */
export const WASI_SP1_GUEST_SOURCES_SHA256 = 'cb8858bb7bbd2063fe871a953fdbb5818fcd17dfe1f4169deaa9f84c018106f7'
