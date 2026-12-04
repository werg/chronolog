# Retired device-specific prover qualification

The single-administrator device-registry backend was removed in the unpublished
verified-sharing refactor. Its source, separate runtime route, proof assets and
CI workflows are superseded by [sequence proofs](../../proofs/sequence/README.md).
Its reusable producer, pinned STARK verification profile and qualified Keccak
adapter now live in [proofs/common](../../proofs/common/README.md).

Earlier device-registry execution or proof measurements do not qualify the
current sequence image. Current qualification must name exact image IDs, verifier
hashes, original signed fixtures and actual resolved receipts.
