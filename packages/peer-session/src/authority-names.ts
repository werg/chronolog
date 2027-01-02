/** The log's registries of programs: what a name stands for at a place, and why a topic or a domain can't go by it. */
import { wayTo, type Place } from '@chronolog/authority'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { placeOfDomain } from './authority-acts.js'
import { domainUsesAt, reject, type AuthorityRegisters, type AuthorityRegistersRecord, type AuthorityRejected } from './authority-registers.js'
import { GENESIS_POSITION, settlesTopics, topicTimes } from './domain-records.js'
import { settlementOf } from './log-anchors.js'
import type { VerifierBinding } from './log-session-types.js'
import { checkInlineProgram } from './program-bodies.js'
import {
  DEFAULT_SQLITE_BUILTIN, REGISTRY_NAME, registryEntryAt, SEQUENCE_REGISTRY, sequenceProfile, SQLITE_BUILTIN_REF, STANDARD_REGISTRY, type RegistryKind,
  type RegistrySegment,
} from './program-registry.js'
import { isSequencePolicy, SEQUENCE_KINDS } from './sequence-policies.js'

/** Whether a domain of the log begins under the sequence verifier `name` (`SEQUENCE_REGISTRY`). Else an entry of the log names it first. */
export function beginsUnder(regs: Pick<AuthorityRegistersRecord, 'domainFinality'>, name: string): boolean {
  for (const [first] of regs.domainFinality.values()) if (first?.from === GENESIS_POSITION && first.verifier.verifier === name && isSequencePolicy(first.verifier.policy)) return true
  return false
}

/** Where the registry entries of a name that were said for one place stand in `registry`. */
export const registryKey = (name: string, at: Place): string => (at === '/' ? name : `${name} ${at}`)

/**
 * The registry entry `name` has at `position` for what stands at `at`: what was said there or at the nearest place above it. What the log says of it is in
 * its registers. Until it does, a standard name is the program that this build has: no entry of the log says which, so it is not among the registers, and
 * what signers sign of them is the same whatever build they have.
 */
export function registryAt(regs: Pick<AuthorityRegistersRecord, 'registry' | 'domainFinality'>, name: string, position: number, at: Place): Omit<RegistrySegment, 'from'> | undefined {
  for (const place of [...wayTo(at)].reverse()) {
    const said = registryEntryAt(regs.registry, registryKey(name, place), position)
    if (said !== undefined) return said
  }
  return STANDARD_REGISTRY.get(name) ?? (SEQUENCE_REGISTRY.has(name) && beginsUnder(regs, name) ? SEQUENCE_REGISTRY.get(name) : undefined)
}

/** Why `name` cannot be used as a `kind` program at `position` (`REGISTRY_NAME_UNKNOWN`), or null. */
function registryNameRefusal(regs: AuthorityRegisters, name: string, kind: RegistryKind, position: number, at: Place): AuthorityRejected | null {
  const entry = registryAt(regs, name, position, at)
  if (entry === undefined) return reject('REGISTRY_NAME_UNKNOWN', `no registry entry ${name}`)
  if (entry.registry !== kind) return reject('REGISTRY_NAME_UNKNOWN', `${name} is a ${entry.registry} entry, not a ${kind} one`)
  return null
}

/**
 * Why a binding in `domain` cannot run under interpreter `name` at `position`, or null: it must be an
 * 'interpreter' entry (`REGISTRY_NAME_UNKNOWN`) the domain lists (`REGISTRY_NAME_UNLISTED`). `at`: the place of what is bound, in the domain.
 */
export function interpreterRefusal(regs: AuthorityRegisters, name: string, domain: string, position: number, at: Place = placeOfDomain(domain)): AuthorityRejected | null {
  return registryNameRefusal(regs, name, 'interpreter', position, at) ?? usesRefusal(domainUsesAt(regs, domain, position), name, domain)
}

/**
 * Why a binding in `domain` cannot run under builtin entry `name` at `position`, or null: it must be
 * a `'builtin'` entry (`REGISTRY_NAME_UNKNOWN`) the domain lists (`REGISTRY_NAME_UNLISTED`).
 */
export function builtinRefusal(regs: AuthorityRegisters, name: string, domain: string, position: number, at: Place = placeOfDomain(domain)): AuthorityRejected | null {
  return registryNameRefusal(regs, name, 'builtin', position, at) ?? usesRefusal(domainUsesAt(regs, domain, position), name, domain)
}

/**
 * Resolve any `'builtin'` registry name in a binding's `builtins` map to its content-addressed ref
 * at `position`, and inherit a rotated/custom default `'sqlite'` entry when `'chronolog:sqlite'` is omitted.
 */
export function resolveBindingBuiltins(
  regs: AuthorityRegisters,
  raw: Readonly<Record<string, string>>,
  domain: string,
  position: number,
  at: Place,
): { readonly builtins: Readonly<Record<string, string>>; readonly refused?: undefined } | { readonly refused: AuthorityRejected } {
  const sqlite = raw['chronolog:sqlite']
  if (sqlite !== undefined && REGISTRY_NAME.test(sqlite)) {
    const refused = builtinRefusal(regs, sqlite, domain, position, at)
    if (refused !== null) return { refused }
    return { builtins: { ...raw, 'chronolog:sqlite': registryAt(regs, sqlite, position, at)!.ref } }
  }
  if (sqlite === undefined) {
    const def = registryAt(regs, DEFAULT_SQLITE_BUILTIN, position, at)
    if (def !== undefined && def.registry === 'builtin' && def.ref !== SQLITE_BUILTIN_REF) {
      return { builtins: { ...raw, 'chronolog:sqlite': def.ref } }
    }
  }
  return { builtins: raw }
}

/** Why a domain whose listed names are `uses` cannot name `name` (`REGISTRY_NAME_UNLISTED`), or null. */
function usesRefusal(uses: readonly string[] | undefined, name: string, domain: string): AuthorityRejected | null {
  return uses?.includes(name) === true ? null : reject('REGISTRY_NAME_UNLISTED', `${domain} does not list ${name}`)
}

export const settlesSingly = (regs: AuthorityRegisters, domain: string): boolean => { const first = regs.domainFinality.get(domain)?.[0]; return first !== undefined && settlesTopics(first.verifier) }

/** Why `domain` cannot become final under `binding` from `position` on, or null. What it uses from then on stands in the registers already. */
export function finalityRefusal(regs: AuthorityRegisters, domain: string, { verifier, policy }: VerifierBinding, position: number): AuthorityRejected | null {
  const before = regs.domainFinality.get(domain)?.[0]?.verifier
  if (domain === AUTHORITY_DOMAIN && before !== undefined && isSequencePolicy(policy) !== isSequencePolicy(before.policy)) return reject('AUTHORITY_MALFORMED', 'whether somebody orders the rules, or voters close them, is chosen at the start of the log')
  if (before !== undefined && topicTimes(before) !== topicTimes({ verifier, policy })) return reject('AUTHORITY_MALFORMED', `whether ${domain} settles each topic by itself, and when topics close, is chosen at its start`)
  // Who is there the authority settles, by its own votes
  const present = domain === AUTHORITY_DOMAIN ? null : settlementOf({ policy })?.oneLiarIn ?? null
  if (present !== null && settlementOf(regs.domainFinality.get(AUTHORITY_DOMAIN)?.at(-1)?.verifier ?? { policy: 'none' })?.oneLiarIn !== present) return reject('AUTHORITY_MALFORMED', 'members vote while they are there only where they do so in the authority too')
  // The verifier is a 'finality' registry name, listed by the domain, where the binding starts
  const named = registryNameRefusal(regs, verifier, 'finality', position, placeOfDomain(domain)) ?? usesRefusal(domainUsesAt(regs, domain, position), verifier, domain)
  if (named !== null) return named
  // The program that name runs judges certificates of the policy's kind, or votes
  const { profile } = registryAt(regs, verifier, position, placeOfDomain(domain))!
  return (isSequencePolicy(policy) ? profile !== sequenceProfile(policy.kind) : SEQUENCE_KINDS.some(kind => profile === sequenceProfile(kind)))
    ? reject('DOMAIN_LANE_FINALITY_MISMATCH', `${verifier} runs ${profile}`) : null
}

/** Why an inline program body cannot stand for `ref` (`checkInlineProgram`), or null. */
export function inlineBodyRefusal(ref: string, bytes: Uint8Array, maxBytes: number): AuthorityRejected | null {
  try {
    checkInlineProgram(ref, bytes, maxBytes)
    return null
  } catch (err) {
    const code = err instanceof Error && err.message === 'PROGRAM_BODY_TOO_LARGE' ? 'PROGRAM_BODY_TOO_LARGE' : 'PROGRAM_BODY_MISMATCH'
    return reject(code, `the inline body does not stand for ${ref}`)
  }
}
