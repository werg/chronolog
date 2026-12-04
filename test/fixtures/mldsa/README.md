# External-message-representative vectors

`external-mu.json` contains the 15 ML-DSA-65 external-mu signature-verification
cases from NIST ACVP group 9 (three accepting and twelve rejecting). Secret-key
fields are omitted. The fixture records its original source URL, pinned commit
and SHA-256 digest; the tests check the independent expected acceptance results.

These complement ordinary-signature/context/domain differential tests and the
private canonical-core bindings proved by the sequence guest. A valid signature
over a supplied representative alone does not authenticate any claimed operation.
