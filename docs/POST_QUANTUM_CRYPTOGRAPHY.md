# Post-quantum cryptography

## Decision and scope

Chronolog uses **ML-DSA-65 for application signatures** and **pure FIPS 203 ML-KEM-768
for recipient key encapsulation**. AES-256-GCM protects
encrypted payloads. This is a coordinated change to the unreleased protocol:
keys, wire validation, persistence, reducers and downstream consumers change
together. There is no Ed25519 acceptance path, classical-only key-wrapping
fallback, or old-key migration.

The immediate motivation is the [December 2, 2026 NSA announcement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
calling for accelerated post-quantum adoption after disclosures about existing
cryptography. The [joint ONCD/NSA/CISA statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
does not identify the affected primitive or publish an attack.
[Filippo Valsorda's analysis](https://words.filippo.io/nsa-advisory/) infers a
particular concern for 256-bit elliptic curves. That inference informs the
precautionary decision; this document does not claim that a public Ed25519 break
has been demonstrated.

The application protocol is under our control, so there is no benefit in taking
an intermediate RSA or P-384 signature step. ML-DSA is standardized in
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). ML-DSA-65 is our chosen
general-purpose parameter set, not a claim of CNSA 2.0 compliance: CNSA's
ML-DSA-87/ML-KEM-1024 profile is different. Pure ML-KEM-768 is specified by
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final). Its HPKE KEM identifier is
[0x0041](https://www.iana.org/assignments/hpke). The key schedule uses RFC 9180,
HKDF-SHA256 and AES-256-GCM. No X25519 component or fallback remains in the
application recipient suite. External standards adapters are explicitly separate.

## Cryptographic inventory

| Surface | Current application construction | Main implementation |
| --- | --- | --- |
| Device and agent identity; operation, fork origin, record, checkpoint and attestation signatures | ML-DSA-65, checked by one protocol verification rule | `packages/protocol/src/primitives.ts`, `packages/protocol/src/v2.ts`, `packages/protocol/src/branches.ts`, `packages/authority/src/` |
| Reducer verification and authority policies | `chronolog:crypto` `crypto@5`, `verifyMLDSA65`; signed messages retain their protocol domain and canonical encoding | `packages/materializer/src/quickjs-sandbox.ts`, `packages/materializer/src/std/` |
| Ephemeral signals and anonymous-envelope mailbox membership | ML-DSA-65 | `packages/signals/src/`, `packages/crypto/src/signatures.ts` |
| Flat recipient lockboxes, selective sealing and recovery-share transport | ML-KEM-768 with the existing domain-bound HPKE key schedule and AES-256-GCM | `packages/crypto/src/mlkem.ts`, `packages/crypto/src/hpke.ts`, `packages/peer-session/src/social-recovery.ts` |
| Key-Tagged TreeKEM | ML-KEM-768 copath and recipient boxes | `packages/crypto/src/keytree.ts`, `packages/peer-session/src/key-groups.ts` |
| 2027-ready PQ-MLS group key schedule (v3) | `MLS_256_MLKEM768_AES256GCM_SHA256_MLDSA65` (RFC 9420 TreeKEM, ML-KEM-768 HPKE, ML-DSA-65, AES-256-GCM, SHA-256) | `packages/kernel/src/mls-pq.ts`, `packages/kernel/src/crypto-suites.ts` |
| Operation envelopes and content encryption | HKDF-SHA256 and AES-256-GCM; authenticated log/group/epoch scope | `packages/crypto/src/epoch.ts`, `packages/peer-session/src/` |
| Merkle/CAS identities, commitments and HMAC | Existing SHA-256/HMAC-SHA256 constructions | `packages/protocol/src/primitives.ts`, `packages/records/src/`, `packages/crypto/src/signatures.ts` |
| Browser/native device retention and hosted wrap keys | Retained ML-DSA and ML-KEM-768 secret material, handled by the device API | `packages/peer-session/src/device.ts`, `packages/peer-session/src/browser-device.ts`, `packages/peer-session/src/native.ts`, `packages/peer-session/src/wrap-keys.ts` |

Hash and symmetric primitives are not interchangeable with public-key
signatures. The advisory motivates removing the classical asymmetric dependency;
it is not evidence that SHA-256 or AES-256-GCM has failed. Existing hash lengths
and domain-separated identities remain explicit protocol choices. Their
security targets should be assessed independently before making a blanket
security-strength claim about the complete system.

## Encoding and verification contract

ML-DSA-65 public keys are **1,952 bytes**, signatures **3,309 bytes**, and retained
key-generation seeds **32 bytes**. ML-KEM-768 public keys are **1,184 bytes** and its
retained d||z secret seed is **64 bytes**. Public hex strings are twice their byte
length. A participant key must not be validated as if it were a 32-byte log or
content hash.

Protocol consumers use the shared signing-key/signature validators and size
constants. Reject incorrectly sized, malformed and noncanonical encodings
before verification. As required by FIPS 204, a public key or signature of the
wrong length must not be accepted. Crypto primitive errors at an untrusted
verification boundary become rejection, never successful admission.

Use the maintained implementation of standardized ML-DSA, not the earlier
Dilithium wire format or internal signing interface. Signatures use the fixed
FIPS 204 external context `chronolog/ML-DSA-65/v1` and continue to bind the exact
message and its existing protocol purpose; an authenticated
payload must also pass the ordinary log-target, role, expiry, replay and
authorization checks. The fixed algorithm avoids a peer-selected downgrade
path. Updating the reducer crypto manifest makes the verification semantics
part of the pinned runtime.

The device recipient field is **`wrapKey`**, containing the ML-KEM-768 key. There
is no separate optional post-quantum recipient field. The supported flat suite
is `hpke-mlkem768-aes256gcm`; the supported tree suite is
`hpke-tree-mlkem768-aes256gcm`. ML-KEM-768 is mandatory even when a group omits an
explicit `minSuite`. Padding and author hiding remain independent policy
choices, and `mailboxTag` is now an ML-DSA-65 signature too.

Signing may use fresh randomness. An operation's exact signed bytes must be
persisted before acknowledging storage and reused on delivery retry. Re-signing
an identical payload is not a substitute for retrying the original operation.
Replica replay verifies retained bytes and remains deterministic. Seeds are
private keys: persist, scope, derive and erase them with the same care as an
expanded secret key; never put them in participant metadata or logs.

Signing handles are frozen capabilities whose methods execute in their owning
bundle. Separately packaged sessions, authority and signals can share a handle;
secret bytes remain inside its closure, export honors extractability, and
destruction invalidates all consumers.

Storage and authorization compare the complete public key. Fact-pack author
tables store 1,952-byte entries separately from 32-byte operation/log digests;
branch policies, event origins, checkpoint metadata and retained operation
references retain the full signer. Local source handles remain bounded opaque
identifiers, with authentication checked against the complete key.

The verification tree includes official NIST ACVP ML-KEM-768 key-generation, encapsulation, decapsulation and key-validation vectors
in `test/fixtures/mlkem/`, ML-DSA differential checks against Node/OpenSSL, and
seeded properties for mutation rejection, message-purpose binding, cached
verification parity and deterministic replay from an isolated signed CAS graph.
The mandatory-suite TLA+ model and adversarial key-box properties cover downgrade
and scope/recipient binding. Exposure receipts bind the ML-DSA recipient identity,
its sole ML-KEM-768 wrap key, log/group/commitment and derived mailbox verifier;
mutation tests reject classical keys, cross-protocol signatures and the removed
parallel wrap-key field.

### Native symbolic proof results

The symbolic key-group and TreeKEM models use ideal post-quantum boxes. The
pure-KEM confidentiality model `mlkem_secrecy.pv` replaces the obsolete hybrid
component-compromise model. ProVerif has checked its secrecy query; this is an
ideal-primitive result, not a computational proof of ML-KEM or implementation
refinement. The full Tamarin/ProVerif gate must pass for the revised composition.
The [model README](../specs/crypto/README.md) records scope and limits.

`pnpm verify:crypto` requires all native tools and successful proof verdicts.
An explicit `--allow-missing-tools` diagnostic is not a successful gate.

## Downstream composition

Tendriller must use the same ML-DSA identity and ML-KEM-768 recipient contract for
browser enrollment, device proofs, agents, host attestations, hosted
participants, publication and passkey-derived keyrings. Its bootstrap,
registration and persistence formats must not silently recover an old
Ed25519/X25519 identity or accept a classical-only recipient. The
`tendriller-contrib` examples use the same two public fields, revised sizes and
current reducer builtin.

Build the downstream authority/session archives from a clean Chronolog commit
and record their source provenance. Update the pinned artifacts as one
composition; old archives are not evidence that the revised source works.
Cookbook `sources:` entries and generated reading indexes must follow that
composition. No deployed state migration is required for these unpublished
projects.

## Remaining work before a deployment claim

### Transport, identity providers and passkeys

Audit the real HTTPS termination, CDN/load balancer, origin TLS connection,
outbound HTTPS and WebRTC/DTLS implementation. Configure and verify TLS 1.3
with an appropriate standardized ML-KEM hybrid where supported. Changing
application signatures or encrypted lockboxes does not change those negotiated
connections, their certificates or the confidentiality of data outside the
application envelope. Deployment configuration and live handshakes need their
own evidence.

Tendriller's external OAuth sign-in, provider keys, tokens and account recovery
remain upstream trust dependencies. ML-DSA host attestations accurately prove
what the host authorized; they do not upgrade how an external provider
authenticated the account. Review which account or host assertions may admit a
new reader/administrator under each policy.

Tendriller's owned OAuth JWT signer uses RSA of at least 3,072 bits (`RS256`)
where external JOSE interoperability requires it. This is a classical
interoperability boundary, not a post-quantum signature claim. Its private
application/agent/host signatures still use ML-DSA-65. Hosted MCP and outbound
OAuth secret envelopes use the ML-KEM-768 application recipient contract, while
external provider connections retain their own transport and authentication
requirements.

Web Push remains another concrete exception: Tendriller's `server/src/push.ts`
implements the browser-mandated P-256 VAPID/ECDH and `aes128gcm` protocols.
Notification transport must not become an alternative authority path or carry
secrets whose confidentiality is being claimed to have post-quantum protection.
Qualify or constrain its use independently of application lockboxes.

`@chronolog/crypto/standards` isolates the classical P-256 adapter.
`verifyP256` remains a low-level reducer helper for explicitly selected external
WebAuthn integrations. It is not a Chronolog identity algorithm and is not
post-quantum. A custom policy that grants authority solely from that evidence
reintroduces a classical trust anchor. The passkey PRF/keyring flow is a
separate issue: deriving ML-DSA/ML-KEM-768 keys from a PRF output does not establish
post-quantum security for the authenticator, its synchronization service,
recovery flow or host-served broker. Assess those dependencies for the intended
admission policy; require existing administrator approval where that is the
desired trust model.

### Platform and package evidence

Exercise the exact packed artifacts on Node, supported browsers and Cloudflare
Workers/workerd. Include persisted device reopen, enrollment, private-log
bootstrap, passkey-derived keyring unlock, agent/host signatures, flat and tree
rotation, social recovery, anonymous envelopes, signals and signed
publications. Check public keys/signatures and invalid encodings against an
independent implementation or standard vectors. Local unit tests, an archive
build and a deployment test provide different evidence; record which actually
ran.

`pnpm test:pq-platforms --workerd-package /path/to/installed/workerd` runs the
portable signing and HPKE code in Node, a real Chromium page and workerd. Node
creates one retained signature/ciphertext fixture; each foreign runtime verifies
and opens it, signs a distinct response and encapsulates a reply that Node
verifies and opens. Every direction also rejects mutated signatures, incorrect
signature purposes, wrong recipients, mutated encapsulations/ciphertexts and
incorrect HPKE `info`/AAD. Install Chromium with `pnpm exec playwright install
chromium`; the dedicated CI workflow installs the pinned workerd package too.
All three runtimes are required: an unavailable runtime is recorded and makes
the command fail. The JSON report records exact bundle/fixture/response hashes,
runtime versions, source commit and dirty status in
`artifacts/post-quantum-platforms/`. This qualifies these compiled source
bundles; downstream archive and deployment qualification remains separate.

### Size, cost and abuse limits

Re-measure signature generation/verification, browser startup and replay,
signal rates, Worker CPU use, package bytes and storage. Measure full member
records and evidence, not only raw signature size: ML-DSA public keys appear in
rosters, operation authors, maps and proofs. Revisit control-operation limits,
topic-state limits, HTTP/body/header limits, replication frames, snapshots and
large-group rotations using realistic workloads. Pre-change timings and
thousand-member size figures do not qualify the new format. Keep rejection
bounded so larger untrusted inputs cannot create unbounded work or memory use.

### Independent cryptographic review

Obtain independent review of the protocol integration: ML-KEM-768/HPKE suite and
domain binding, key-generation/derivation and erasure, randomized signatures and
retry identity, complete trust-anchor replacement, authorization and recovery
paths, and deterministic cross-platform rejection. The project already has
symbolic/property/differential verification infrastructure; update its models
and run the applicable gates, with missing tools and unexecuted platform tests
reported explicitly. Passing repository tests is not a cryptographic audit,
FIPS validation or a guarantee about external infrastructure.

## 2027-ready Post-Quantum MLS (v3)

In addition to Key-Tagged TreeKEM, `@chronolog/kernel` (`packages/kernel/src/mls-pq.ts`) implements a pure post-quantum RFC 9420 MLS group-key suite designed for arrival-ordered key domains:

- **Fixed ciphersuite (`PQ_MLS_CIPHERSUITE`):** `MLS_256_MLKEM768_AES256GCM_SHA256_MLDSA65`
  - **KEM:** FIPS 203 ML-KEM-768 (1,184-byte leaf encryption keys, HPKE KEM `0x0041`).
  - **Signatures:** FIPS 204 ML-DSA-65 (1,952-byte leaf identity keys, 3,309-byte leaf/update/commit signatures with domain separation `chronolog/pq-mls/{leaf,update,commit}/v1`).
  - **AEAD & KDF:** AES-256-GCM, HKDF-SHA256, and SHA-256 transcript/confirmation hashing (`HMAC-SHA256` confirmation tags).
- **Zero classical-only fallback:** leaf creation, leaf verification, and commit verification strictly enforce exact 1,952-byte ML-DSA-65 and 1,184-byte ML-KEM-768 key sizes and reject any classical Ed25519 or X25519 key or alternate suite identifier (`PQ_MLS_INVALID_IDENTITY_KEY`, `PQ_MLS_INVALID_ENCRYPTION_KEY`, `PQ_MLS_UNSUPPORTED_SUITE`).
- **Deterministic zero-RNG commit verification:** `verifyMlsCommitDeterministic(publicState, commit, options)` uses zero randomness and zero wall-clock imports, making it safe for blind verifiers, deterministic WASM execution, and replay. It checks sequential epoch progression, `prevTreeHash`/`nextTreeHash` integrity, ML-DSA-65 leaf and commit signatures, complete path-secret coverage over active leaves only, and post-removal exclusion (`excludedIdentityKeys` ensures removed members neither remain in the ratchet tree nor receive an encrypted path secret).
- **External commits:** offline or newly admitted devices can advance a group without an online member by authoring an External Commit (`senderLeafIndex: null`) carrying `externalCommitAuth` (`credentialKind: 'keyring' | 'recovery' | 'invite'` plus `proofHash`), gated deterministically by the log's `authorizeExternalCommit` policy callback.
- **Runtime tier enforcement:** `CryptoSuiteRegistry` (`packages/kernel/src/crypto-suites.ts`) marks `SUITE_MLDSA65_HASH`, `SUITE_TREEKEM_MLKEM768_HASH`, and `SUITE_MLS_PQ_HASH` as `2027-pq`; constrained serverless Workers without a bundled jet for a given suite fail loudly with `UnsupportedSuiteOnWorkerError` rather than falling back or invoking dynamic `WebAssembly.compile`.

## Sequence proofs

The retired device-specific proof backend, its Ed25519-era routes and its separate
ML-DSA prototype have been removed. The unified backend verifies original
ML-DSA-65 operation sequences with reusable private authentication or disclosed
external-mu authentication, then computes bounded attributes or closed-profile records
snapshot commitments. Authority and outbox queries use ordinary pinned-program replay. See [sequence proofs](SEQUENCE_PROOFS.md)
and the [current qualification status](../proofs/sequence/README.md).

Only resolved transparent succinct STARKs are accepted. Fake/dev, composite,
Groth16, unresolved assumptions, publisher-selected image IDs and unsupported
hash suites are rejected. The pinned RISC Zero 3.1.0 execution and recursion
soundness targets are 96 and 99 bits under its stated conjectures; these are
independent of ML-DSA-65's category and are not measured quantum attack costs.
The project-maintained Keccak adapter has independent provenance and SHAKE
vector/streaming qualification, but is not an upstream-audited cryptographic patch.
Fresh receipts and platform checks are required for every changed image.
