# Post-quantum cryptography

## Decision and scope

Chronolog uses **ML-DSA-65 for application signatures** and **X-Wing
(ML-KEM-768 + X25519) for recipient key encapsulation**. AES-256-GCM protects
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
ML-DSA-87/ML-KEM-1024 profile is different. X-Wing retains its X25519 component
as part of a defined hybrid construction; it does not offer an X25519-only
alternative. Its ML-KEM component is specified by
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final). X-Wing itself is currently
an [IETF Internet-Draft](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11),
so this protocol pins its construction and suite identifier; it does not claim
that the hybrid construction is a finalized FIPS or RFC standard.

## Cryptographic inventory

| Surface | Current application construction | Main implementation |
| --- | --- | --- |
| Device and agent identity; operation, branch, record, checkpoint and attestation signatures | ML-DSA-65, checked by one protocol verification rule | `packages/protocol/src/primitives.ts`, `packages/protocol/src/v2.ts`, `packages/protocol/src/branches.ts`, `packages/authority/src/` |
| Reducer verification and authority policies | `chronolog:crypto` `crypto@3`, `verifyMLDSA65`; signed messages retain their protocol domain and canonical encoding | `packages/materializer/src/quickjs-sandbox.ts`, `packages/materializer/src/std/` |
| Ephemeral signals and anonymous-envelope mailbox membership | ML-DSA-65 | `packages/signals/src/`, `packages/crypto/src/signatures.ts` |
| Flat recipient lockboxes, selective sealing and recovery-share transport | X-Wing with the existing domain-bound HPKE key schedule and AES-256-GCM | `packages/crypto/src/xwing.ts`, `packages/crypto/src/hpke.ts`, `packages/peer-session/src/social-recovery.ts` |
| Key-Tagged TreeKEM | X-Wing copath and recipient boxes | `packages/crypto/src/keytree.ts`, `packages/peer-session/src/key-groups.ts` |
| Operation envelopes and content encryption | HKDF-SHA256 and AES-256-GCM; authenticated log/group/epoch scope | `packages/crypto/src/epoch.ts`, `packages/peer-session/src/` |
| Merkle/CAS identities, commitments and HMAC | Existing SHA-256/HMAC-SHA256 constructions | `packages/protocol/src/primitives.ts`, `packages/records/src/`, `packages/crypto/src/signatures.ts` |
| Browser/native device retention and hosted wrap keys | Retained ML-DSA and X-Wing secret material, handled by the device API | `packages/peer-session/src/device.ts`, `packages/peer-session/src/browser-device.ts`, `packages/peer-session/src/native.ts`, `packages/peer-session/src/wrap-keys.ts` |

Hash and symmetric primitives are not interchangeable with public-key
signatures. The advisory motivates removing the classical asymmetric dependency;
it is not evidence that SHA-256 or AES-256-GCM has failed. Existing hash lengths
and domain-separated identities remain explicit protocol choices. Their
security targets should be assessed independently before making a blanket
security-strength claim about the complete system.

## Encoding and verification contract

ML-DSA-65 public keys are **1,952 bytes**, signatures **3,309 bytes**, and retained
key-generation seeds **32 bytes**. X-Wing public keys are **1,216 bytes** and its
retained secret seed is **32 bytes**. Public hex strings are twice their byte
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

The device recipient field is **`wrapKey`**, containing the X-Wing key. There
is no separate optional post-quantum recipient field. The supported flat suite
is `hpke-xwing-aes256gcm`; the supported tree suite is
`hpke-tree-xwing-aes256gcm`. X-Wing is mandatory even when a group omits an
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

The verification tree includes the three published X-Wing known-answer vectors
in `test/fixtures/xwing/`, ML-DSA differential checks against Node/OpenSSL, and
seeded properties for mutation rejection, message-purpose binding, cached
verification parity and deterministic replay from an isolated signed CAS graph.
The mandatory-suite TLA+ model and adversarial key-box properties cover downgrade
and scope/recipient binding. Exposure receipts bind the ML-DSA recipient identity,
its sole X-Wing wrap key, log/group/commitment and derived mailbox verifier;
mutation tests reject classical keys, cross-protocol signatures and the removed
parallel wrap-key field.

### Native symbolic proof results

On 2026-12-03, **Tamarin 1.12.0 with Maude 3.5.1** verified all nine lemmas in
the three key-group, TreeKEM and branch models, including four executable
compromise/decryption witnesses. **ProVerif 2.05** proved anonymous-envelope
observational equivalence, exposure-notice authenticity and epoch-key secrecy
under disclosure of the classical X-Wing component. Deliberately leaking the
post-quantum component, granting a removed member its new epoch, or granting a
child-only member the parent key produced the expected native counterexamples.

These are symbolic results for the stated ideal primitives and role models.
The X-Wing model assumes that decryption requires both component secrets; it
does not establish the real combiner's computational security or prove that the
implementation refines the model. The anonymity model does not cover traffic
analysis, and the exposure correspondence proves potential disclosure rather
than delivery. The [model README](../specs/crypto/README.md) records the exact
scope, proof output, model corrections, native negative controls and pinned
installation instructions.

`pnpm verify:crypto` requires all native tools and successful proof verdicts,
including Tamarin wellformedness checks. The dedicated CI job installs pinned,
checksum-verified official tools and runs the same gate. An explicit
`--allow-missing-tools` diagnostic reports `INCOMPLETE`; it is not a successful
verification gate. Local native runs have completed; a queued CI job is separate
evidence until its result is available.

## Downstream composition

Tendriller must use the same ML-DSA identity and X-Wing recipient contract for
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
OAuth secret envelopes use the X-Wing application recipient contract, while
external provider connections retain their own transport and authentication
requirements.

Web Push remains another concrete exception: Tendriller's `server/src/push.ts`
implements the browser-mandated P-256 VAPID/ECDH and `aes128gcm` protocols.
Notification transport must not become an alternative authority path or carry
secrets whose confidentiality is being claimed to have post-quantum protection.
Qualify or constrain its use independently of application lockboxes.

`verifyP256` remains a low-level reducer helper for explicitly selected external
WebAuthn integrations. It is not a Chronolog identity algorithm and is not
post-quantum. A custom policy that grants authority solely from that evidence
reintroduces a classical trust anchor. The passkey PRF/keyring flow is a
separate issue: deriving ML-DSA/X-Wing keys from a PRF output does not establish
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

Obtain independent review of the protocol integration: X-Wing/HPKE suite and
domain binding, key-generation/derivation and erasure, randomized signatures and
retry identity, complete trust-anchor replacement, authorization and recovery
paths, and deterministic cross-platform rejection. The project already has
symbolic/property/differential verification infrastructure; update its models
and run the applicable gates, with missing tools and unexecuted platform tests
reported explicitly. Passing repository tests is not a cryptographic audit,
FIPS validation or a guarantee about external infrastructure.

## Device-registry proof upgrade

The private-witness device-registry profile proves authorization without publishing
its signed history. Its guest verifies ML-DSA-65 with the exact Chronolog FIPS 204
context, complete 1,952-byte signer and 1,216-byte X-Wing recipient keys, and a
16 KiB operation decoder limit. The supported statement binds the source genesis,
exact target, signer, wrapping key, sorted operation coverage and Boolean result.
Full signed-history replay implements the same registry and remains available
when disclosure of that history is appropriate.

The public format is one succinct STARK from patched RISC Zero and `r0vm` 3.1.0,
with pinned circuit roots, Poseidon2, successful execution, a fixed image and
resolved assumptions. Fake/dev, raw composite and Groth16 receipts are rejected
before recursive deserialization. The runtime verifies owned receipt/journal
bytes, requires the guest's exact journal encoding, and checks the requested
query and accumulated coverage. A publisher cannot select another verifier or
program image.

A narrowly scoped project-owned adapter routes RustCrypto Keccak's full-round
permutation through RISC Zero's official deferred-proof API. ML-DSA 0.1.2 and
SHAKE 0.1.0 remain unchanged. The production image checks the exact commitments
to its Keccak proof obligations, and the producer cryptographically resolves them
before releasing the receipt. The qualification gates include 144 SHAKE stream
and vector comparisons and 24 native/actual-guest/QuickJS history comparisons.
This adapter has pinned provenance and retained licenses; it is not an
upstream-audited crate patch.

Both committed synthetic fixtures have complete replacement receipts and exact
journals, plus genuine conditional receipts that must fail authorization. CI
rebuilds the verifier in two independent paths, verifies both positive and
conditional fixtures natively, and checks actual Node, Chromium and workerd
verdicts and deterministic fuel. Public integration tests cover authenticated CAS
transfer, cold restoration, admission, blind-host parity and revocation retracting
previously admitted membership and writes. The package exports both pinned raw
and metered WASM; Workers supply the metered module through trusted static imports.

Portable verification enforces a 16 MiB WASM linear-memory ceiling, a 1 MiB receipt
cap and a 32 KiB journal cap. Direct and CAS verification default to 2,000,000
fuel units, or use the caller's shared invocation meter. The qualification report
records actual fixture measurements separately from these enforced limits.
Native generation retains independently verified checkpoints, preserving the
original randomized execution when resuming.

The enclosing proof system has its own assumptions. RISC Zero's documented
conjectural 96-bit execution and 99-bit recursion soundness targets are separate
from ML-DSA-65's category; neither is a measured quantum attack cost. The
hash-based proof avoids a pairing-based wrapper, but ML-DSA inside the guest does
not increase the proof system's security parameter. Upstream also qualifies its
zero-knowledge argument. See [the exact proof profile, reproduction commands and
qualification limits](../proofs/device-registry/README.md).

## References

- [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- [Noble post-quantum implementation](https://github.com/paulmillr/noble-post-quantum)
- [Chronolog protocol contract](CRDT_CONTRACT.md)
- [Cryptographic verification models](../specs/crypto/)
