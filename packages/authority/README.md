# `@chronolog/authority`

Portable signed records, application input schemas, and the authority model: principals, words, powers, rules and the one module that says who may do what. It runs identically in Node.js, browsers and Cloudflare Workers and imports no materializer, SQLite or storage code.

## Exports

- **Signed records (`codec.ts`):** `createSigningIdentity`, `exportSigningIdentity`, `importSigningIdentity`, `signRecord`, `verifyRecord`, `encodeRecord`, `decodeRecord`, `recordDigest`, `equalRecord`.
- **Application descriptions (`definition.ts`):** `validateApplicationDescription`, `applicationDescriptionDigest`, `checkedApplicationInputSchema`, `parseApplicationInput`.
- **Authority model (`model.ts`):** principals, targets, words and standard roles.
- **Powers and rules (`power.ts`, `rule.ts`):** the forms of a power and of a rule, and what is wrong with one.
- **Places (`place.ts`):** where rules and powers stand, and which of these places lie above which. The crate `rust/core/places` has the same, and both are tested with its `tests/places.json`.
- **Rights (`rights.ts`, `@chronolog/authority/rights`):** `Rights` asks the module `wasm/rights.wasm` (crate `rust/core/rights`, runner `rights-module.ts`) about rows: until when somebody may do something, who holds it, and whether a change of rights is its author's to make. See `docs/AUTHORITY_MODEL.md` §5.

This package is internal: it ships inside `@chronolog/peer-session`, not on its own. A host, CLI or
tab that only signs or verifies imports `@chronolog/peer-session/signing` (ML-DSA-65 and the
signed-record codec, about 180 KB minified), so every entry it loads shares one ML-DSA module and
one verification memo, and workerd installs one `mldsa65.wasm`.
