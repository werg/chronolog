# `@chronolog/crypto`

Pure-JS and WebCrypto cryptography for Chronolog. No native builds; identical behaviour in Node.js 22.15+, browsers and Cloudflare Workers.

## Exports

- **Signatures:** shared FIPS 204 ML-DSA-65 helpers from `@chronolog/protocol`: `verifyMLDSA65Sync`, `signMLDSA65Sync`, and `mldsa65PublicKeyFromSeedSync`. Public keys are 1952 bytes and signatures 3309 bytes; secret seeds are 32 bytes. `hmacSha256Sync` remains the symmetric MAC helper.
- **External WebAuthn interoperability:** `verifyP256Sync(publicKey, message, signature, format)` verifies P-256 with explicit `'der'` or `'compact'` encoding. This helper is not post-quantum and is never the Chronolog identity/signature scheme.
- **HPKE (`hpke.ts`):** the RFC 9180 base-mode key schedule with ML-KEM-768, HKDF-SHA256 and AES-256-GCM. `hpkeSealBase`, `hpkeOpenBase`, `hpkeSendExportBase` and `hpkeReceiveExportBase` use only this suite; application channel keys come from the exporter. `generateMlKemKeyPair` returns a 1184-byte public key and 64-byte private seed; `mlkemPublicKeyFromSeed` derives its public key. Encapsulations are 1088 bytes.
- **Lockboxes:** the sole suite is `KEY_BOX_SUITE_MLKEM` (`hpke-mlkem768-aes256gcm`). There is no classical-only suite or recipient downgrade.
- **Epoch AEAD (`epoch.ts`):** the single payload suite `hkdf-aes-256-gcm`: a per-payload AES-256-GCM key and IV derived with HKDF-SHA256 from the epoch key and a random 192-bit salt (the 24-byte envelope nonce). `encryptEpochPayload` / `decryptEpochPayload` with optional power-of-two bucket padding (`paddingBucketBytes`, `padPlaintext`, `unpadPlaintext`), and `epochKeyCommitment`.
- **Recovery:** GF(256) Shamir secret sharing (`splitSecret`, `combineShares` from `@chronolog/crypto/shamir`).
