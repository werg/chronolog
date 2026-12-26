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
export const WASI_SP1_BASE_ELF_SHA256 = '450a315f1141d89a967c9d0cf5bf78e53127c2f4ea6cd2b720605924617571c8'
export const WASI_SP1_REFERENCE_ELF_SHA256 = 'b770e77b330d4e935fe7f715516944604a40d72dbc710155e9f279161cb8be0f'
export const WASI_SP1_REFERENCE_VK = 'a53b70689886d060ec26845c1b1d3d78c13f9815e243ba012595150aec765f76'
export const WASI_SP1_AGGREGATOR_ELF_SHA256 = '2f9e4562b6d03ec8149cb720d8a87dcf331dacbcab6a57465214decad4505158'
export const WASI_SP1_AGGREGATOR_VK = '2f9d1d17072d8e168fcd3e5a21b14d363653af149beca74cf28c16063f570e0a'
export const WASI_SP1_COMPILER_ELF_SHA256 = '6ac8a80deb3835b8c87a07332ae2219f0a0278c496fafa3042723d3456184776'
export const WASI_SP1_COMPILER_VK = '5d92bd0809358a2a6438fa0f1c512f04d4bf3d4099ade31a1994625cd2eefe1f'
export const WASI_SP1_QUANTUM_ELF_SHA256 = '1c815d6690aef9c92c42a408900549991c064332213640bfd3364fcf614228b0'
export const WASI_SP1_QUANTUM_VK = '61c8011d51da7c6f06466166b1a4705c47a5b81f23c49a31cddc5127c6f6d86b'
export const WASI_SP1_QUANTUM_AOT_BASE_ELF_SHA256 = '83ba0f0dfce5fe19e2a089da19188dbc54ca4e059d23041d8721b392ebc53b8a'
/** Digest of the SP1 guest sources (`tools/lib/receipt-verifier-inputs.ts`). */
export const WASI_SP1_GUEST_SOURCES_SHA256 = '08bd569bb9c666ee8e047a7b18a26ca27b89e9141d6af7abd4bc3696621e1e29'
