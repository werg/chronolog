import { bytesToHex } from '@chronolog/canonical'
import { computeFactId, encodeKernelCbor, type SignedFact } from '@chronolog/kernel'
import { signerId, type GenesisSigners } from './authority-signers.js'
import { AUTHORITY_DOMAIN, createAuthorityFact, type AuthorityAssertion } from './datalog-authority.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session-identity.js'
import type { LogSession } from './log-session.js'
import type { VerifierBinding } from './log-session-types.js'
import type { StepName } from '@chronolog/authority'

const PASSKEYS = new WeakMap<Uint8Array, LogPrincipalIdentity>()

/** The passkey of a log's owner: the same one each time. */
export function passkeyOf(owner: Pick<LogPrincipalIdentity, 'signingSeed'>): LogPrincipalIdentity {
  let key = PASSKEYS.get(owner.signingSeed)
  if (key === undefined) PASSKEYS.set(owner.signingSeed, key = createLogIdentity())
  return key
}

/** What the genesis says of who signs, where the owner's passkey and only device make a step together. */
export const withPasskey = (owner: Pick<LogPrincipalIdentity, 'signingSeed'>): Partial<GenesisSigners> => ({ proofs: { [signerId(passkeyOf(owner).publicKeyHex)]: 'passkey' } })

/** The two facts by which the owner's device and passkey name who orders after the step `last`. */
export function stepFacts(logId: string, owner: LogPrincipalIdentity, last: StepName, orders: Readonly<Record<string, VerifierBinding>>, atMs: number): readonly [SignedFact, SignedFact] {
  const step = { number: last.number, hash: last.hash }
  const changes = [{ orders: Object.fromEntries(Object.entries(orders).map(([domain, verifier]) => [domain, bytesToHex(encodeKernelCbor(verifier))])) }]
  const ask = createAuthorityFact({ logId, author: owner, authorTimeMs: atMs, assertions: [{ relation: 'signers_ask', changes, step }] })
  const say = createAuthorityFact({ logId, author: passkeyOf(owner), authorTimeMs: atMs + 1, assertions: [{ relation: 'signers_say', ask: computeFactId(ask), word: { yes: {} }, step }] })
  return [ask, say]
}

/** `s`, the owner's device, and the owner's passkey name who orders, once the device has stated `before`; the facts are at `s` alone. */
export async function nameOrderers(s: LogSession, orders: Readonly<Record<string, VerifierBinding>>, atMs: number, before: readonly AuthorityAssertion[] = []): Promise<void> {
  const last = s.authority!.latest().registers.signers.step, number = last.number + 1
  if (before.length > 0) {
    const res = await s.submitAuthority(before, { authorTimeMs: atMs })
    if (!res.ok) throw new Error(`${res.code}: ${res.reason}`)
  }
  await s.ingestPeerFacts(AUTHORITY_DOMAIN, stepFacts(s.logId, s.identity, last, orders, atMs + 1))
  if (s.authority!.latest().registers.signers.step.number !== number) throw new Error('the step was refused')
}
