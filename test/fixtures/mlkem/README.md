# Pure ML-KEM-768 independent vectors

These are the first three cases in each ML-KEM-768 group of NIST ACVP's
FIPS 203 key-generation and encapsulation/decapsulation fixtures, including
invalid key checks and implicit rejection. `sources.json` records upstream
revision URLs and SHA-256 digests of the full downloaded inputs. Values are
synthetic public test data. Expected results come from NIST, not this implementation.

The protocol stores the 64-byte `d || z` seed. The 2400-byte `dk` in NIST's
vectors is the expanded decapsulation key, reconstructed transiently and erased.
