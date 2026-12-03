# Inactive classical proof artifacts

`device-registry-verifier.wasm` and `device-registry-verifier-metered.wasm` are
historical RISC Zero verifier artifacts for the retired Ed25519/X25519
`risc0-device-registry/v1` profile. They are retained only as qualification
references and rejection-test inputs. The active APIs reject this profile and
`tools/package-peer-session.mjs` does not export either asset.

See [the retirement scope and required new qualification](../../../proofs/device-registry/README.md).
