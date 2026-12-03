# Device-registry proof artifacts

This directory is the release location for the fixed ML-DSA-65 device-registry
verifier. The RISC Zero 3.1.0 profile accepts an unconditional succinct STARK
receipt for the locally pinned guest and its exact public journal.

| Asset | Use | Peer-session package export |
| --- | --- | --- |
| `device-registry-verifier.wasm` | Raw verifier for dynamic instrumentation and compilation | `@chronolog/peer-session/device-registry-verifier.wasm` |
| `device-registry-verifier-metered.wasm` | Instrumented verifier for a trusted static `WebAssembly.Module` import | `@chronolog/peer-session/device-registry-verifier-metered.wasm` |

[The local artifact descriptor](../src/device-registry-proof-artifact.ts) pins
both SHA-256 digests, the verifier CAS reference, and the guest image ID.
[The package builder](../../../tools/package-peer-session.mjs) requires both
files and verifies their digests before packaging. The files and descriptor are
included in provenance inputs; the packaged bytes also appear in the provenance
SHA-256 map. Packaging consumes the committed qualified artifacts; generating a
new local verifier does not automatically replace those release inputs.

Static hosts supply `observationProofModules` from trusted build imports, keyed
by `DEVICE_REGISTRY_METERED_VERIFIER_SHA256`. A transport publisher cannot choose
the verifier or populate this trusted module map.

Builds first write into `proofs/device-registry/artifacts/`. Release preparation
copies the qualified raw and metered verifier into this directory and the actual
receipt, journal, and unresolved negative receipt into each committed fixture
directory. The browser gate requires both the projection and admission fixtures:

```sh
node tools/test-device-registry-proof-browser.mjs
# Optional explicit browser executable:
node tools/test-device-registry-proof-browser.mjs --chromium-executable /path/to/chromium
```

It runs the shared real-proof probe in dynamic and static Chromium, checks
identical statements and deterministic fuel use, and exercises invalid receipts,
unresolved proof assumptions, altered queries, and exhausted budgets. Static
verification must complete without runtime compilation. Complete qualification
also covers Node and workerd; see
[the guest and qualification procedure](../../../proofs/device-registry/README.md).
