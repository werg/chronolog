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
export const WASI_SP1_BASE_ELF_SHA256 = 'eb57ae73cb748db801c8eed6afe05f59526b7b87fdd9493bac99115c2ed1b1d5'
export const WASI_SP1_REFERENCE_ELF_SHA256 = '472bf3ba50025d33e8ba8716b6b330fbe04b236ff9f36cf07812beb044dc5448'
export const WASI_SP1_REFERENCE_VK = '2147e274d871616c123d7247bf0c745c611d0b7297804a63e23c364f8aab8d13'
export const WASI_SP1_AGGREGATOR_ELF_SHA256 = '2f9e4562b6d03ec8149cb720d8a87dcf331dacbcab6a57465214decad4505158'
export const WASI_SP1_AGGREGATOR_VK = '2f9d1d17072d8e168fcd3e5a21b14d363653af149beca74cf28c16063f570e0a'
export const WASI_SP1_COMPILER_ELF_SHA256 = '75a2297ec9e75dd7511d6d18637728cf4a26f3c8486a8a1037b36463c7e0c93c'
export const WASI_SP1_COMPILER_VK = '3711d21dab4911622841fb7450307c2b6679ac0bc125d8225c7d802ff9edb86f'
export const WASI_SP1_QUANTUM_ELF_SHA256 = '5090a444abd4ab3b7d0c3044777841610745207da7e103f3848bdc6559cb851d'
export const WASI_SP1_QUANTUM_VK = '4e5da961c566e309a741356dad27f610882afa44f64daa5cb365fa1c5fbe9040'
/** Digest of the SP1 guest sources (`tools/lib/receipt-verifier-inputs.ts`). */
export const WASI_SP1_GUEST_SOURCES_SHA256 = '6998be89a1d492b03edbdbc5fb2b629f9e6748283b77bb9da8e7287358150744'
