/**
 * What a session does for an entry that somebody approves (`log-approver.ts`), and for the rule that asks for it (docs/APPROVALS.md).
 * A file of its own: most pages never load it.
 */
import { bytesToHex, hexToBytes, KEY_SCHEME, principalIdSync, principalOf, sha256Sync, type PrincipalId } from '@chronolog/canonical'
import { draftParts, encodeEntry, readEntry, type EntryDraft } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import type { ApprovalObject } from './approval.js'
import { writeStatement } from './authority-relations.js'
import { admitKeyringAs, approversOf, AUTHORITY_DOMAIN, said, type ApprovalRule, type AuthorityAssertion, type AuthoredEntry, type AuthorityRegisters } from './datalog-authority.js'
import { domainLabel } from './domain-records.js'
import { alsoApproved, sealApproved, signsAlso, type ApprovedSigner, type Approver } from './log-approver.js'
import { declarations, type LogSessionAuthoringAccess } from './log-session-authoring.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import type { LogSession } from './log-session.js'
import { programBytes, proposalBytes, releaseBytes } from './named-bytes.js'

export { sealApproved }

const random = (): Uint8Array => globalThis.crypto.getRandomValues(new Uint8Array(32))

/** `approver`, with whom this device signs along where an approval takes two keys and nobody else was named. */
export function withDevice(approver: Approver, regs: Pick<AuthorityRegisters, 'approval' | 'signers'> | undefined, device: LogPrincipalIdentity): Approver {
  return (regs?.approval?.need ?? 1) === 1 || approver.also !== undefined || !(device.id in regs!.signers.devices) ? approver : alsoApproved(approver, signsAlso(device))
}

/** An entry of the log's authority (`createAuthorityEntry`), said and dated once `approver` agreed, and signed by them. */
export async function createApprovedAuthorityEntry(params: { readonly logId: string; readonly creator: PrincipalId; readonly approver: Approver; readonly now: () => number; readonly assertions: readonly AuthorityAssertion[] }): Promise<AuthoredEntry> {
  const { logId: log, creator, approver, now, assertions } = params, says = { request: { id: bytesToHex(random()) }, says: assertions.map(said) }
  const signer = await approver.ask({ log, creator, domain: AUTHORITY_DOMAIN, draft: says }), along = approver.also === undefined ? [] : [approver.also], seed = random()
  const open = { head: { log: hexToBytes(log), domain: AUTHORITY_DOMAIN, by: principalIdSync(signer.publicKey), at: now() }, seed, parts: draftParts({ ...says, along: along.map(key => principalIdSync(key)), approved: { from: signer.askedFrom } }, seed) }
  const entry = { ...open, seal: await sealApproved(signer, open) }
  return { entry: encodeEntry(entry), keys: [signer.publicKey, ...along].map(key => [KEY_SCHEME, key] as const), said: readEntry(entry) }
}

/** Ask `asked` for an entry that says `says`. `draft`: what to write now, just as it was asked. */
export async function askApprover(
  session: Pick<LogSessionAuthoringAccess, 'authorityView' | 'domainSpecs' | 'identity' | 'logId' | 'creator' | 'learnKey'>, asked: Approver, domain: string, says: EntryDraft,
): Promise<{ readonly draft: EntryDraft; readonly signer: ApprovedSigner }> {
  const approver = withDevice(asked, session.authorityView?.latest().registers, session.identity), label = domainLabel(session.domainSpecs.get(domain)) ?? 'public'
  const draft = { ...says, request: says.request ?? { id: bytesToHex(random()) }, content: declarations(label, says, [...says.content ?? []]) }
  const signer = await approver.ask({ log: session.logId, creator: session.creator(), domain, draft })
  if (approver.also !== undefined) session.learnKey(approver.also)
  return { draft: { ...draft, approved: { from: signer.askedFrom }, ...(approver.also === undefined ? {} : { along: [principalIdSync(approver.also)] }) }, signer }
}

/** What to say, one entry each, so that `rule` stands: whoever approves under it is let in first. `approved`: the entry that takes an approval where a rule stands. */
export function ruleChanges(regs: AuthorityRegisters | undefined, rule: ApprovalRule | null): readonly { readonly says: readonly AuthorityAssertion[]; readonly approved: boolean }[] {
  const next = rule === null ? null : { ...rule, on: [...new Set(rule.on)].sort(), ...(rule.by === undefined ? {} : { by: [...new Set(rule.by.map(principalOf))].sort() }) }
  const out = next === null || regs === undefined || regs.signers.need !== null ? [] : approversOf(regs, next).filter(key => !regs.devices.has(principalOf(key)))
  return [
    ...(out.length > 0 ? [{ says: out.flatMap(key => admitKeyringAs(key, 'owner', 'approval', false)), approved: false }] : []),
    ...(canonicalJson(next) === canonicalJson((regs?.approval ?? null) as JsonValue) ? [] : [{ says: [{ relation: 'approval', approval: next } as const], approved: true }]),
  ]
}

/** What the approval window wants to look at, as far as the log has it (`LogApplicationSession.approvalObject`). */
export async function approvalObjectOf(session: LogSession, what: ApprovalObject): Promise<Uint8Array | null> {
  if ('module' in what) return session.readContentRange(what.module, 0, Number.MAX_SAFE_INTEGER)
  if ('entry' in what) return session.heldEntries(AUTHORITY_DOMAIN)?.find(e => e.said.id === what.entry)?.entry ?? null
  const registers = session.authority?.latest().registers
  if ('program' in what) {
    const bound = [...registers?.bindings.values() ?? []].find(b => b.programHash === what.program)
    return bound === undefined ? null : programBytes(bound)
  }
  if (!('sha256' in what)) return null
  const proposal = registers?.proposals.get(what.sha256)
  if (proposal !== undefined) return proposalBytes(session.logId, proposal.nonce, proposal.assertions.map(writeStatement))
  return [undefined, ...registers?.releases.values() ?? []].map(releaseBytes).find(bytes => bytesToHex(sha256Sync(bytes)) === what.sha256) ?? null
}
