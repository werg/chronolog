import { bytesToHex, principalOf, type StepName, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'
import type { GenesisSigners } from './authority-signers.js'
import type { EndsNamed } from '@chronolog/authority'
import { createAuthorityEntry, type AuthoredEntry } from './authority-fold.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session-identity.js'
import type { LogSession } from './log-session.js'
import type { VerifierBinding } from './log-session-types.js'

const PASSKEYS = new WeakMap<Uint8Array, LogPrincipalIdentity>()

/** The passkey of a log's owner: the same one each time. */
export function passkeyOf(owner: Pick<LogPrincipalIdentity, 'signingSeed'>): LogPrincipalIdentity {
  let key = PASSKEYS.get(owner.signingSeed)
  if (key === undefined) PASSKEYS.set(owner.signingSeed, key = createLogIdentity())
  return key
}

/** What the genesis says of who signs, where the owner's passkey and only device make a step together. */
export const withPasskey = (owner: Pick<LogPrincipalIdentity, 'signingSeed'>): Partial<GenesisSigners> => ({ proofs: { [principalOf(passkeyOf(owner).publicKeyHex)]: 'passkey' } })

/** The two entries by which the owner's device and passkey name who orders after the step `last`; `goesOn`: where the rules go on. */
export function stepFacts(logId: string, owner: LogPrincipalIdentity, last: StepName, orders: Readonly<Record<string, VerifierBinding>>, atMs: number, goesOn: EndsNamed = {}): readonly [AuthoredEntry, AuthoredEntry] {
  const step = { number: last.number, hash: last.hash }
  const changes = [{ orders: Object.fromEntries(Object.entries(orders).map(([domain, verifier]) => [domain, bytesToHex(encodeKernelCbor(verifier))])) }, ...(Object.keys(goesOn).length === 0 ? [] : [{ goesOn }])]
  const ask = createAuthorityEntry({ logId, author: owner, authorTimeMs: atMs, assertions: [{ relation: 'signers_ask', changes, step }] })
  const say = createAuthorityEntry({ logId, author: passkeyOf(owner), authorTimeMs: atMs + 1, assertions: [{ relation: 'signers_say', ask: ask.said.id, word: { yes: true }, step }] })
  return [ask, say]
}

/** `s`, the owner's device, and the owner's passkey name who orders, once the device has stated `before`; the facts are at `s` alone. */
export async function nameOrderers(s: LogSession, orders: Readonly<Record<string, VerifierBinding>>, atMs: number, before: readonly AuthorityAssertion[] = []): Promise<void> {
  const last = s.authority!.latest().registers.signers.step, number = last.number + 1
  if (before.length > 0) {
    const res = await s.submitAuthority(before, { authorTimeMs: atMs })
    if (!res.ok) throw new Error(`${res.code}: ${res.reason}`)
  }
  const facts = stepFacts(s.logId, s.identity, last, orders, atMs + 1, AUTHORITY_DOMAIN in orders ? await s.endsWithout(new Set(), { rules: true }) : {})
  await s.ingestPeerEntries(AUTHORITY_DOMAIN, facts.map(f => f.entry), { keys: facts.flatMap(f => f.keys) })
  if (s.authority!.latest().registers.signers.step.number !== number) throw new Error('the step was refused')
}
