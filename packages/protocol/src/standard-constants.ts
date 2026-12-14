/**
 * Protocol constants with no dependencies, shared verbatim by host code and the standard
 * programs that run on the log (`std/programs/*`, bundled by `tools/compile-std-programs.mjs`).
 * Import nothing here: every reducer that names one of these bundles this file as is.
 */

/** ML-DSA-65 (the one signature scheme): public key and signature sizes in bytes. */
export const MLDSA65_PUBLIC_KEY_BYTES = 1952
export const MLDSA65_SIGNATURE_BYTES = 3309
export const MLDSA65_SEED_BYTES = 32

/** ML-KEM-768 (the one key-wrap scheme): encapsulation key and ciphertext sizes in bytes. */
export const MLKEM768_PUBLIC_KEY_BYTES = 1184
export const MLKEM768_ENCAPSULATED_KEY_BYTES = 1088

/** Host attestation (`chronolog/host-attestation/v2`) domain and time window, read by `@chronolog/authority`'s v2 admission. */
export const HOST_ATTESTATION_DOMAIN = 'chronolog/host-attestation/v2'
export const HOST_ATTESTATION_SKEW_MS = 120_000
export const HOST_ATTESTATION_MAX_AGE_MS = 3_600_000

/**
 * Capabilities on a log with Datalog authority (the page log), whose roles are owner > admin >
 * key-courier > writer > reader. Its authority actions (`role_capability`) are
 * `LOG_AUTHORITY_ACTIONS`. Programs ask in the one capability grammar (reducers' `ctx.can`, SQL
 * `chronolog_can()`), and on the page log each word means holding one of the actions
 * `LOG_PROGRAM_CAPABILITIES` lists for it:
 * - `reader`, `member`: `read` (every member);
 * - `writer`: `write` (writers and up);
 * - `publisher`: `bind`, which binds programs and publishes releases (admins and up);
 * - `administrator`: `bind` or `admin`. Whoever may rebind a program can already do anything it
 *   allows, so binders administer the application (admins and up); `admin` (the owner) governs
 *   the log itself;
 * - `agent`: a member's device signed in as an agent account.
 * `guardian` and `scope:<name>` mean nothing on the page log. Asking for them, or for any other
 * name, is a program error (`capability:unknown`), never a silent no.
 */
export const LOG_AUTHORITY_ACTIONS: readonly string[] = Object.freeze(['admin', 'bind', 'admit', 'deliver_keys', 'write', 'read'])
export const LOG_PROGRAM_CAPABILITIES: Readonly<Record<string, readonly string[]>> = Object.freeze({
  reader: Object.freeze(['read']),
  member: Object.freeze(['read']),
  writer: Object.freeze(['write']),
  publisher: Object.freeze(['bind']),
  administrator: Object.freeze(['bind', 'admin']),
})
/** The names a program may ask on the page log: `LOG_PROGRAM_CAPABILITIES` and `agent`. */
export const LOG_PROGRAM_CAPABILITY_NAMES: ReadonlySet<string> = new Set([...Object.keys(LOG_PROGRAM_CAPABILITIES), 'agent'])
/** What a page-log session answers (`LogApplicationSession.can`): the authority actions and the program names. */
export const LOG_CAPABILITIES: ReadonlySet<string> = new Set([...LOG_AUTHORITY_ACTIONS, ...LOG_PROGRAM_CAPABILITY_NAMES])

/**
 * Everything a principal holding the authority `actions` can (`LOG_CAPABILITIES`, in a fixed
 * order): those actions and each program word one of them grants. `agent` is the caller's to add.
 */
export function logCapabilitiesOf(actions: readonly string[]): string[] {
  const out = LOG_AUTHORITY_ACTIONS.filter(a => actions.includes(a))
  for (const [word, grantedBy] of Object.entries(LOG_PROGRAM_CAPABILITIES)) {
    if (grantedBy.some(a => actions.includes(a))) out.push(word)
  }
  return out
}

/** The capabilities a host pass may carry (`@chronolog/authority`'s v2 admission). */
export const HOST_PASS_CAPABILITIES: readonly string[] = Object.freeze(['writer'])

/** Hex shapes of the keys above, for validators on both sides of the log. */
export const SIGNING_PUBLIC_KEY_HEX = new RegExp(`^[0-9a-f]{${MLDSA65_PUBLIC_KEY_BYTES * 2}}$`, 'u')
export const SIGNATURE_HEX = new RegExp(`^[0-9a-f]{${MLDSA65_SIGNATURE_BYTES * 2}}$`, 'u')
export const WRAP_KEY_HEX = new RegExp(`^[0-9a-f]{${MLKEM768_PUBLIC_KEY_BYTES * 2}}$`, 'u')
export const HASH_HEX = /^[0-9a-f]{64}$/u

