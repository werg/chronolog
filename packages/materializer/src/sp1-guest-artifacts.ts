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
export const WASI_SP1_BASE_ELF_SHA256 = '16e75a420a1a2da4cf6d3ad022d4eea62b76ddb661d1e7bcf0a888abe4483f91'
export const WASI_SP1_REFERENCE_ELF_SHA256 = '472bf3ba50025d33e8ba8716b6b330fbe04b236ff9f36cf07812beb044dc5448'
export const WASI_SP1_REFERENCE_VK = '2147e274d871616c123d7247bf0c745c611d0b7297804a63e23c364f8aab8d13'
export const WASI_SP1_AGGREGATOR_ELF_SHA256 = '2f9e4562b6d03ec8149cb720d8a87dcf331dacbcab6a57465214decad4505158'
export const WASI_SP1_AGGREGATOR_VK = '2f9d1d17072d8e168fcd3e5a21b14d363653af149beca74cf28c16063f570e0a'
export const WASI_SP1_COMPILER_ELF_SHA256 = '42b03ecb88011575815eca8e0d04d862dfe49cd16cd72259bea703d5eab2ad07'
export const WASI_SP1_COMPILER_VK = '57871e52394e304e8d48810c60db647475c55c11d2227371ec7c2e5a0535491a'
export const WASI_SP1_QUANTUM_ELF_SHA256 = 'baf99adc7c84444956f725ec0cf305e28c345683c36afe61809cdf3ff6965cc9'
export const WASI_SP1_QUANTUM_VK = '5801ef195f1d7058d54a013b8214d61c03654d002560f74f6c037a1cc60c2762'
/** Digest of the SP1 guest sources (`tools/lib/receipt-verifier-inputs.ts`). */
export const WASI_SP1_GUEST_SOURCES_SHA256 = '20b85c868e641ec7b22ddaa5643a15ed5fc1f567ee47559a0131014cb9ba48f8'
