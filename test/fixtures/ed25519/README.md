# Ed25519 edge-case vectors

Inputs for the differential tests of Chronolog's Ed25519 rule (`packages/protocol/src/ed25519-vectors.test.ts`,
`tools/test-ed25519-differential.mjs`).

- `wycheproof-ed25519.json`: Project Wycheproof `testvectors_v1/ed25519_test.json`
  (https://github.com/C2SP/wycheproof, Apache License 2.0), unmodified.
- `speccheck-cases.json`: the twelve edge cases of Chalkias, Garillot and Nikolaenko, "Taming the
  many EdDSAs" (https://github.com/novifinancial/ed25519-speccheck `cases.json`, Apache License
  2.0), unmodified.
