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
export const WASI_SP1_BASE_ELF_SHA256 = '60b111a2e76f06f1368faadc94034cbf73ca44ae8f1ee4fdbe287a6c4324e83c'
export const WASI_SP1_REFERENCE_ELF_SHA256 = 'afbb679356a61985e95f81f5150891bf2f75d0973e92e4265f346ab46ec86b5f'
export const WASI_SP1_REFERENCE_VK = 'e5564d069676770ef3c5b51f6fb4b043b2988911cfa58b39ae3cb407f4f56d20'
export const WASI_SP1_AGGREGATOR_ELF_SHA256 = '3d931b1d66f35cc9c361abfe7416e255707beceac2ed06630af67e1938852c7a'
export const WASI_SP1_AGGREGATOR_VK = '2f9d1d17072d8e168fcd3e5a21b14d363653af149beca74cf28c16063f570e0a'
export const WASI_SP1_COMPILER_ELF_SHA256 = 'dd7f2b04d7cdb15bbc9409c152e1a2c0081da10b5b6ec419fe8aaf4b07b96d33'
export const WASI_SP1_COMPILER_VK = '97d9520b1582b1591cb823182437f31e4b73d87b79745c210feaef656765d83f'
export const WASI_SP1_QUANTUM_ELF_SHA256 = '68d76ad11d10003dbe9bdf78ab7bf44ab9a2b99197eb1f32fdc9a63ec8f5b70d'
export const WASI_SP1_QUANTUM_VK = 'afb96d7123ad9b45cac8db7434f41119607f4c44fa944d7b8077995b75303151'
/** Digest of the SP1 guest sources (`tools/lib/receipt-verifier-inputs.ts`). */
export const WASI_SP1_GUEST_SOURCES_SHA256 = 'e37f4fd1c0ccd2dedb1ee7c5a7dcf5ffd9f82c84f00a0eb0dd3665503ec8d12d'
