# `@chronolog/crypto`

Pure-JS and WebCrypto cryptography for Chronolog. No native builds; identical behaviour in Node.js 22.15+, browsers and Cloudflare Workers.

## Exports

- **Signatures:** `verifyEd25519Sync` (re-exported from `@chronolog/protocol`; the single strict Ed25519 verifier used everywhere), `signEd25519Sync`, `ed25519PublicKeyFromSeedSync`, `hmacSha256Sync`, and `verifyP256Sync(publicKey, message, signature, format)` for ECDSA P-256 (ES256 / WebAuthn). P-256 verification needs an explicit `P256SignatureFormat`: `'der'` (WebAuthn) or `'compact'` (`r || s`).
- **HPKE (RFC 9180, `hpke.ts`):** base mode with the full RFC 9180 key schedule (`hpkeBaseKeySchedule`) for `DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM` (`HPKE_SUITE`): `hpkeSealBase`, `hpkeOpenBase`, and exporter-based `hpkeSendExportBase` / `hpkeReceiveExportBase` (application keys come from the exporter, never the traffic key). X25519 key helpers: `generateX25519KeyPair`, `importX25519PublicKey`, `importX25519PrivateKey`, `exportX25519PrivateKey`.
- **Hybrid post-quantum X-Wing (`xwing.ts`):** ML-KEM-768 + X25519 as an RFC 9180 KEM: `generateXWingKeyPair`, `xwingPublicKeyFromSeed`, `xwingSealBase`, `xwingOpenBase`, size constants. Lockboxes name their suite explicitly: `KEY_BOX_SUITE_X25519` (`hpke-x25519-aes256gcm`) or `KEY_BOX_SUITE_XWING` (`hpke-xwing-aes256gcm`); a key group's `minSuite` rejects weaker boxes.
- **Key-Tagged TreeKEM (`keytree.ts`):** O(log N) group rotation over structural-sharing public CAS DAGs (`chronolog-keytree-dag/v1` roots, `chronolog-keytree-subtree/v1` subtrees, `chronolog-keytree-leaves/v1` leaf directories): `buildTreeEpochUpdate`, `openTreeEpoch`, `writeKeyTreeToCas`, `readKeyTreeFromCas`, `deriveTreeEpochKey`, suites `KEY_TREE_SUITE_X25519` / `KEY_TREE_SUITE_XWING`. See [sub-linear group rotation](../../docs/SUBLINEAR_GROUP_ROTATION.md).
- **Epoch AEAD (`epoch.ts`):** the single payload suite `hkdf-aes-256-gcm`: a per-payload AES-256-GCM key and IV derived with HKDF-SHA256 from the epoch key and a random 192-bit salt (the 24-byte envelope nonce). `encryptEpochPayload` / `decryptEpochPayload` with optional power-of-two bucket padding (`paddingBucketBytes`, `padPlaintext`, `unpadPlaintext`), and `epochKeyCommitment`.
- **Mailbox keys:** `deriveEpochMailboxKeyPair(epochKey)` derives the per-epoch Ed25519 key whose public half is published as `mailboxVerifyKey` and whose signature is an anonymous envelope's `mailboxTag`.
- **Recovery:** GF(256) Shamir secret sharing (`splitSecret`, `combineShares`).
