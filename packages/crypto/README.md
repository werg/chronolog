# `@chronolog/crypto`

Pure-JS and WebCrypto cryptography for Chronolog. No native builds; identical behaviour in Node.js 22.15+, browsers and Cloudflare Workers.

## Exports

- **Signatures:** shared FIPS 204 ML-DSA-65 helpers from `@chronolog/protocol`: `verifyMLDSA65Sync`, `signMLDSA65Sync`, and `mldsa65PublicKeyFromSeedSync`. Public keys are 1952 bytes and signatures 3309 bytes; secret seeds are 32 bytes. `hmacSha256Sync` remains the symmetric MAC helper.
- **External WebAuthn interoperability:** `verifyP256Sync(publicKey, message, signature, format)` verifies P-256 with explicit `'der'` or `'compact'` encoding. This helper is not post-quantum and is never the Chronolog identity/signature scheme.
- **HPKE (`hpke.ts`):** the RFC 9180 base-mode key schedule with X-Wing (`ML-KEM-768 + X25519`), HKDF-SHA256 and AES-256-GCM. `hpkeSealBase`, `hpkeOpenBase`, `hpkeSendExportBase` and `hpkeReceiveExportBase` use only this suite; application channel keys come from the exporter. `generateXWingKeyPair` returns a 1216-byte public key and 32-byte private seed; `xwingPublicKeyFromSeed` derives its public key. Encapsulations are 1120 bytes.
- **Lockboxes and TreeKEM:** sole suites `KEY_BOX_SUITE_XWING` (`hpke-xwing-aes256gcm`) and `KEY_TREE_SUITE_XWING`. There is no classical-only suite or recipient downgrade. `buildTreeEpochUpdate`, `openTreeEpoch`, `writeKeyTreeToCas`, `readKeyTreeFromCas` and `deriveTreeEpochKey` implement group rotation over structural-sharing public CAS DAGs. Leaf-directory chunks bound the larger identity records. See [sub-linear group rotation](../../docs/SUBLINEAR_GROUP_ROTATION.md).
- **Epoch AEAD (`epoch.ts`):** the single payload suite `hkdf-aes-256-gcm`: a per-payload AES-256-GCM key and IV derived with HKDF-SHA256 from the epoch key and a random 192-bit salt (the 24-byte envelope nonce). `encryptEpochPayload` / `decryptEpochPayload` with optional power-of-two bucket padding (`paddingBucketBytes`, `padPlaintext`, `unpadPlaintext`), and `epochKeyCommitment`.
- **Mailbox keys:** `deriveEpochMailboxKeyPair(epochKey)` derives the per-epoch ML-DSA-65 key whose public half is published as `mailboxVerifyKey` and whose signature is an anonymous envelope's `mailboxTag`.
- **Recovery:** GF(256) Shamir secret sharing (`splitSecret`, `combineShares`).
