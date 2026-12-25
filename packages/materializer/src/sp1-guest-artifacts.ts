/**
 * Pinned SP1 Hypercube v6.10.0 RV64IM guest artifacts (`tools/build-sp1-guests.mjs`).
 *
 * - `WASI_SP1_BASE_ELF_SHA256`: Mode B base host ELF (`wasi-sp1-base`), stamped per-module in ~1 ms.
 * - `WASI_SP1_REFERENCE_VK`: universal SP1 reference guest (`wasi-sp1-ref`) verifying key; runs any
 *   arbitrary Wasm module under one pinned VK with zero `trustedJetImages` allowlist.
 * - `WASI_SP1_AGGREGATOR_VK`: recursive N-to-1 batch & multi-quantum chain guest (`wasi-sp1-aggregator`) VK.
 * - `WASI_SP1_COMPILER_VK`: proof-carrying Mode B compiler guest (`wasi-sp1-compiler`) VK.
 */
export const WASI_SP1_BASE_ELF_SHA256 = '60c001d2640fd9dfed4c98a19c4fb823f45cb375e3cead4dc96283a0ebd614f2'
export const WASI_SP1_REFERENCE_ELF_SHA256 = 'aeae9745c964371689a463414233dafde4aa2297843961a1508ec7b95b4edeac'
export const WASI_SP1_REFERENCE_VK = '8d7c527bcaa6f347ad743a3881f4b76ade44f87dbe0bbd4f890f8a6a0e65ce06'
export const WASI_SP1_AGGREGATOR_ELF_SHA256 = '69d76eaa5399c40755875b035d7168ce6ceb2c613292ae7676a7c409fe7c4292'
export const WASI_SP1_AGGREGATOR_VK = '2f9d1d17072d8e168fcd3e5a21b14d363653af149beca74cf28c16063f570e0a'
export const WASI_SP1_COMPILER_ELF_SHA256 = 'ef7a36564a0a604b6c53d16e5f15e261c007f540f1c8886c98956f0cbc5c4d1e'
export const WASI_SP1_COMPILER_VK = '1a728a0c6cc58d1c10f1c8443571623f2cceb55a29dedc16d403ec553eef3f58'
/** Digest of the SP1 guest sources (`tools/lib/receipt-verifier-inputs.ts`). */
export const WASI_SP1_GUEST_SOURCES_SHA256 = '815a3099961b0322457a84eae6ea999f92685ce6ed7409cdc93c132912b16c4b'
