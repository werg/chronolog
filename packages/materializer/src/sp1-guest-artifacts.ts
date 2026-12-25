/**
 * Pinned SP1 Hypercube v6.10.0 RV64IM guest artifacts (`tools/build-sp1-guests.mjs`).
 *
 * - `WASI_SP1_BASE_ELF_SHA256`: Mode B base host ELF (`wasi-sp1-base`), stamped per-module in ~1 ms.
 * - `WASI_SP1_REFERENCE_VK`: universal SP1 reference guest (`wasi-sp1-ref`) verifying key; runs any
 *   arbitrary Wasm module under one pinned VK with zero `trustedJetImages` allowlist.
 * - `WASI_SP1_AGGREGATOR_VK`: recursive N-to-1 batch proof aggregator (`wasi-sp1-aggregator`) VK.
 */
export const WASI_SP1_BASE_ELF_SHA256 = '60c001d2640fd9dfed4c98a19c4fb823f45cb375e3cead4dc96283a0ebd614f2'
export const WASI_SP1_REFERENCE_ELF_SHA256 = 'aeae9745c964371689a463414233dafde4aa2297843961a1508ec7b95b4edeac'
export const WASI_SP1_REFERENCE_VK = '8d7c527bcaa6f347ad743a3881f4b76ade44f87dbe0bbd4f890f8a6a0e65ce06'
export const WASI_SP1_AGGREGATOR_ELF_SHA256 = 'd0e3821fcbc756925ede45a450f55179b3b69200510a394118107dbb6d332215'
export const WASI_SP1_AGGREGATOR_VK = '7fefae681ffa53037d6da85645c43d6359e5a719a4eaf6049543ad232a2a8409'
/** Digest of the SP1 guest sources (`tools/lib/receipt-verifier-inputs.ts`). */
export const WASI_SP1_GUEST_SOURCES_SHA256 = '64615dd7a09013395705775916e47b0bdceb27d43886fb5e89107aedf228e2dd'
