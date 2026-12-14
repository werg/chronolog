# `@chronolog/authority`

Portable signed records, application input schemas, and the authority model: principals, capabilities, grants and the one evaluator every consumer asks. It runs identically in Node.js, browsers and Cloudflare Workers and imports no materializer, SQLite or storage code.

## Exports

- **Signed records (`codec.ts`):** `createSigningIdentity`, `exportSigningIdentity`, `importSigningIdentity`, `signRecord`, `verifyRecord`, `encodeRecord`, `decodeRecord`, `recordDigest`, `equalRecord`.
- **Application descriptions (`definition.ts`):** `validateApplicationDescription`, `applicationDescriptionDigest`, `checkedApplicationInputSchema`, `parseApplicationInput`.
- **Authority model (`model.ts`, `rules.ts`, `evaluator.ts`):** principals, targets, capabilities and standard roles; `analyzeAuthorityRules` for a page's rule set; the shared evaluator (`can`, `capsOf`, `holders`, `checkGrant`). See `docs/AUTHORITY_MODEL.md`.

This package is internal: it ships inside `@chronolog/peer-session`, not on its own. A host, CLI or
tab that only signs or verifies imports `@chronolog/peer-session/signing` (ML-DSA-65 and the
signed-record codec, about 180 KB minified), so every entry it loads shares one ML-DSA module and
one verification memo, and workerd installs one `mldsa65.wasm`.
