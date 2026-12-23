# Pure ML-KEM-768 independent vectors

These are the first three ML-KEM-768 cases of NIST ACVP's FIPS 203
key-generation fixtures. `sources.json` records the upstream revision URL and
SHA-256 digest of the full downloaded input. Values are
synthetic public test data. Expected results come from NIST, not this implementation.

The protocol stores the 64-byte `d || z` seed. The 2400-byte `dk` in NIST's
vectors is the expanded decapsulation key, which is never stored.
