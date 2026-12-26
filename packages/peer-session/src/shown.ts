/**
 * Verification helpers for cross-log shown rows and source rules (`docs/SHOWN.md`).
 * Exposed from `@chronolog/peer-session/shown` so external consumers (such as `@chronolog/ledger`)
 * can check shown rows without depending on the private `@chronolog/state-tree` workspace package.
 */
export * from '@chronolog/state-tree/shown'
export { installTreeCheck, preloadTreeCheck } from '@chronolog/state-tree/check'
export { boundCodeAsk, type BoundCode, type BoundCodeAsk, type CodeClaim, readBoundCode } from './bound-code.js'
export { BOUND_CODE_REF, BOUND_CODE_SIGNATURES_REF } from './bound-code-programs.generated.js'
export { type BindingRefusal, BindingRefused, type BoundThen, checkBinding, decodeShownBinding, encodeShownBinding, type ExpectedBinding, type ShownBinding } from './shown-binding.js'
