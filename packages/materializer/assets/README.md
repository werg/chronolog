# Device-registry proof artifacts

No device-registry proof verifier is shipped here. The old Ed25519 verifier
assets have been removed; the ML-DSA guest remains experimental pending complete
proof and runtime qualification. Active proof APIs reject proof-based
authorization, and `tools/package-peer-session.mjs` exports no verifier asset.

Prototype builds write raw and metered WASM into the ignored
`proofs/device-registry/artifacts/` directory. See
[the guest and required qualification](../../../proofs/device-registry/README.md).
