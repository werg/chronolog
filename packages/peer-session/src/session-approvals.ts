/**
 * What a session does for an entry that somebody approves (`log-approver.ts`), and for the rule that asks for it (docs/APPROVALS.md).
 * A file of its own: most pages never load it.
 */
import { bytesToHex, hexToBytes, KEY_SCHEME, principalIdSync, principalOf, sha256Sync, utf8, type PrincipalId } from '@chronolog/canonical'
import { draftParts, encodeEntry, readEntry, type EntryDraft, type RootVote } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import type { ApprovalObject } from './approval.js'
import { writeStatement } from './authority-relations.js'
import { admitKeyringAs, approversOf, AUTHORITY_DOMAIN, displayNameKey, said, type ApprovalRule, type AuthorityAssertion, type AuthoredEntry, type AuthorityRegisters } from './datalog-authority.js'
import { domainLabel } from './domain-records.js'
import { votesDomain } from './entry-log.js'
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

interface Asks { readonly logId: string; readonly creator: PrincipalId; readonly approver: Approver }

/** Ask for an entry that says `draft`: whose key it is, and the entry once it has a date. `more`: another is asked for at once. */
async function askFor({ logId: log, creator, approver }: Asks, domain: string, says: EntryDraft, more = false): Promise<{ readonly by: PrincipalId; readonly write: (at: number) => Promise<AuthoredEntry> }> {
  const draft = { ...says, request: { id: bytesToHex(random()) } }, signer = await approver.ask({ log, creator, domain, draft, ...(more ? { more } : {}) })
  const along = approver.also === undefined ? [] : [approver.also]
  return { by: bytesToHex(principalIdSync(signer.publicKey)) as PrincipalId, async write(at) {
    const seed = random(), open = { head: { log: hexToBytes(log), domain, by: principalIdSync(signer.publicKey), at }, seed, parts: draftParts({ ...draft, along: along.map(key => principalIdSync(key)), approved: { from: signer.askedFrom } }, seed) }
    const entry = { ...open, seal: await sealApproved(signer, open) }
    return { entry: encodeEntry(entry), keys: [signer.publicKey, ...along].map(key => [KEY_SCHEME, key] as const), said: readEntry(entry) }
  } }
}

/** An entry of the log's authority (`createAuthorityEntry`), said and dated once `approver` agreed, and signed by them. */
export async function createApprovedAuthorityEntry({ now, assertions, ...asks }: Asks & { readonly now: () => number; readonly assertions: readonly AuthorityAssertion[] }): Promise<AuthoredEntry> {
  return (await askFor(asks, AUTHORITY_DOMAIN, { says: assertions.map(said) })).write(now())
}

/**
 * What puts a device out by a passkey in the window (`LogApplicationSession.removeDevice`): the passkey's vote for the authority as it is now, and what it says of who
 * signs. One yes is for both, so both are asked for before either is signed. `by`: whose vote it has to be.
 */
export async function askForRemoval(asks: Asks, vote: { readonly says: RootVote; readonly by: PrincipalId } | null, says: readonly AuthorityAssertion[]): Promise<{ readonly vote?: (at: number) => Promise<AuthoredEntry>; readonly fact?: (at: number) => Promise<AuthoredEntry> }> {
  const [voted, fact] = await Promise.all([
    vote === null ? undefined : askFor(asks, votesDomain(AUTHORITY_DOMAIN), { vote: vote.says }, says.length > 0),
    says.length === 0 ? undefined : askFor(asks, AUTHORITY_DOMAIN, { says: says.map(said) }),
  ])
  if (voted !== undefined && voted.by !== vote!.by) throw Object.assign(new Error('APPROVAL_OTHER_PASSKEY: this passkey is not the one named among those who sign for the log'), { code: 'APPROVAL_OTHER_PASSKEY' })
  return { ...(voted === undefined ? {} : { vote: voted.write }), ...(fact === undefined ? {} : { fact: fact.write }) }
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
  if ('name' in what) {
    const name = registers?.displayNames.get(displayNameKey(what.name, registers.accounts.get(what.name as PrincipalId))) ?? registers?.joinRequests.get(what.name as PrincipalId)?.displayName
    return name === undefined ? null : utf8(name)
  }
  if ('program' in what) {
    const bound = [...registers?.bindings.values() ?? []].find(b => b.programHash === what.program)
    return bound === undefined ? null : programBytes(bound)
  }
  if (!('sha256' in what)) return null
  const proposal = registers?.proposals.get(what.sha256)
  if (proposal !== undefined) return proposalBytes(session.logId, proposal.nonce, proposal.assertions.map(writeStatement))
  return [undefined, ...registers?.releases.values() ?? []].map(releaseBytes).find(bytes => bytesToHex(sha256Sync(bytes)) === what.sha256) ?? null
}
