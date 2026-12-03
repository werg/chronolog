# X-Wing known-answer vectors

These three synthetic test vectors are copied unchanged from the X-Wing authors’
[reference repository](https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem/blob/984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd/spec/test-vectors.json),
commit `984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd`.
They are also published in Appendix C of
[draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11#appendix-C).

`packages/crypto/src/crypto.test.ts` checks key generation, deterministic test-only
encapsulation, and decapsulation against all expected public keys, ciphertexts and
shared secrets. These fixed seeds are public test data, never production keys.

The draft is an Internet-Draft, not a finalized RFC. The vectors qualify the exact
ML-KEM-768 + X25519 X-Wing combiner used by Chronolog; ordinary encryption continues
to use fresh cryptographic randomness and the RFC 9180 HPKE key schedule.
