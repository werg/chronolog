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
export const WASI_SP1_BASE_ELF_SHA256 = 'ca18003fc74a4b8ef34a319af21334de9d06f972595a0169936d4b877e58728e'
export const WASI_SP1_REFERENCE_ELF_SHA256 = '4c4b6366f090e63aca196027fa1c40f4629df6f4d5040562a912e3bcce350120'
export const WASI_SP1_REFERENCE_VK = 'ed506d2631269116c023360b08992b526e3a5e180b729364c7913d6014022201'
export const WASI_SP1_AGGREGATOR_ELF_SHA256 = 'd0509484c78afd4887deebd67000159a9e7f1b0eb14134e5a50074250bc382bd'
export const WASI_SP1_AGGREGATOR_VK = 'a73949293e7372564fa0f7787b870a3003eb937e0d9eb0629f984331f8495e3a'
export const WASI_SP1_COMPILER_ELF_SHA256 = 'bbdc2e577c0c152aeec14fee64eb9545ed6c8442bd2b74f4c1df3264123c4ce7'
export const WASI_SP1_COMPILER_VK = '7565137416526d5adc2f6d11fb4dca3769696b1dfddf5c499b54d63e4e0ee01b'
export const WASI_SP1_QUANTUM_ELF_SHA256 = 'ca68633860b11cdb9bd6274ad1c6dec82eb72a14e72a637b4f43389ab5e69d17'
export const WASI_SP1_QUANTUM_VK = 'fe956d3961fe385a9696501cb7d6b44d60710248db4c18458314ba7795d60a17'
export const WASI_SP1_QUANTUM_AOT_BASE_ELF_SHA256 = '6764db844e2963e1908b3024a25aed3c5d66ca9d32e6d2a2eec0d66f9ff7a506'
/** Digest of the SP1 guest sources (`tools/lib/receipt-verifier-inputs.ts`). */
export const WASI_SP1_GUEST_SOURCES_SHA256 = 'd09e929d5fc08d55b9a888a38c0d833c638577b4885325495baa2721dd21c154'
