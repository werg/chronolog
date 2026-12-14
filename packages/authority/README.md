# `@chronolog/authority`

Portable signed records, application input schemas, and the authority model: principals, capabilities, grants and the one evaluator every consumer asks. It runs identically in Node.js, browsers and Cloudflare Workers and imports no materializer, SQLite or storage code.

## Exports

- **Signed records (`codec.ts`):** `createSigningIdentity`, `exportSigningIdentity`, `importSigningIdentity`, `signRecord`, `verifyRecord`, `encodeRecord`, `decodeRecord`, `recordDigest`, `equalRecord`.
- **Application descriptions (`definition.ts`):** `validateApplicationDescription`, `applicationDescriptionDigest`, `checkedApplicationInputSchema`, `parseApplicationInput`.
- **Authority model (`model.ts`, `rules.ts`, `evaluator.ts`):** principals, targets, capabilities and standard roles; `analyzeAuthorityRules` for a page's rule set; the shared evaluator (`can`, `capsOf`, `holders`, `checkGrant`). See `docs/AUTHORITY_MODEL.md`.

`pnpm package:authority` builds the standalone tarball, which includes this README.
