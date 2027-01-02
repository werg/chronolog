/**
 * What a session does for an entry that somebody approves (`log-approver.ts`), and for the rule that asks for it (docs/APPROVALS.md).
 * A file of its own: most pages never load it.
 */
import { bytesToHex, hexToBytes, isTemplate, KEY_SCHEME, principalIdSync, principalOf, sha256Sync, utf8, type PrincipalId, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { draftParts, encodeEntry, readEntry, type EntryDraft, type RootVote } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { agreesOf, roleMay, SIGNERS, type Held, type Place, type Rule, type RuleRow, type Who } from '@chronolog/authority'
import type { ApprovalObject } from './approval.js'
import { writeStatement } from './authority-relations.js'
import { lettingIn } from './authority-lets-in.js'
import { deviceSubjectOf } from './authority-values.js'
import { personOf } from './authority-members.js'
import { displayNameKey, memberIndex, type AuthorityRegisters } from './authority-registers.js'
import { said, type AuthoredEntry } from './authority-fold.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { domainLabel } from './domain-records.js'
import { votesDomain } from './entry-log.js'
import { alsoApproved, sealApproved, signsAlso, type ApprovedSigner, type Approver } from './log-approver.js'
import { declarations, type LogSessionAuthoringAccess } from './log-session-authoring.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import { agree, ruleStatement } from './log-session-rules.js'
import type { LogSession } from './log-session.js'
import { programBytes, proposalBytes, releaseBytes } from './named-bytes.js'

export { sealApproved }

const random = (): Uint8Array => globalThis.crypto.getRandomValues(new Uint8Array(32))

/** `approver`, with whom this device signs along where a rule takes a key of a device beside the one in the window, and nobody else was named. */
export function withDevice(approver: Approver, regs: AuthorityRegisters | undefined, device: LogPrincipalIdentity): Approver {
  if (approver.also !== undefined || regs === undefined) return approver
  // By its key, as one that signs for the log, or in a group, where it stands for its person
  const me = deviceSubjectOf(device.id), counts = (of: Who): boolean => of === me || (of === SIGNERS ? device.id in regs.signers.devices : memberIndex(regs).members.get(of)?.has(personOf(regs, me)) === true)
  const asks = (rule: RuleRow): boolean => agreesOf(rule).some(({ together, keys, of }) => together === true && keys?.join() === 'device' && counts(of))
  return ![...regs.rules.values()].some(asks) ? approver : alsoApproved(approver, signsAlso(device))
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

/** Who is asked first (`LogApplicationSession.askFirst`). */
export interface AskedFirst {
  /** The page that may ask: what another one gets signed counts for nothing. */
  readonly origin: string
  /** Whose approval counts, by their keys. Left out: the owner's passkeys that sign for the log. A log that a group has names them. */
  readonly by?: readonly string[]
  /** Two keys of the owner: the passkey in the window, and a device that signs for the log or a second passkey. */
  readonly need?: 2
}
/** What takes an approval at a guarded place: its programs, its releases, where those come from, and taking back what was written. */
const GUARDED: readonly Held[] = ['bind', 'release', 'sources', 'withdraw']

/** Whether a rule asks for nothing but an approval in a window, or the second key beside it, or for the log's signers in its place. */
const asksWindow = (rule: Rule): boolean => agreesOf(rule).some(a => a.from !== undefined || (a.together === true && (a.keys?.join() === 'device' || a.keys?.join() === 'passkey'))) && rule.ways.every(w => typeof w === 'object' && (w.agree.together === true || w.agree.of === SIGNERS))
const sameRule = ({ at, may, to, ways, fixed }: Rule): string => canonicalJson({ at, may, to: to ?? null, ways, fixed: fixed ?? false } as unknown as JsonValue)

/**
 * What to say so that whatever changes at the places `on` is approved first, by `ask`; null: no longer. `lets` goes first, in an entry of its own: whoever approves has to be in. Said again it takes
 * in a passkey that came since. Some of what changes a guarded place is said elsewhere: at `/` which branch somebody gets, and which log stands behind a name whose releases a program
 * may follow; and in the whole domain what is taken back. A rule there goes along with the first place that needs it, and ends with the last.
 */
export function approvalChanges(regs: AuthorityRegisters, on: readonly Place[], ask: AskedFirst | null): { readonly lets: readonly AuthorityAssertion[]; readonly changes: readonly AuthorityAssertion[] } {
  const { signers } = regs, group = signers.need !== null
  if (ask !== null && group && ask.by === undefined) throw Object.assign(new Error('APPROVAL_NOBODY: a group has this log, so the rule names whose approval counts (`by`)'), { code: 'APPROVAL_NOBODY' })
  const passkeys = ask?.by?.map(key => principalOf(key)) ?? Object.entries(signers.proofs).flatMap(([key, kind]) => (kind === 'passkey' ? [principalOf(key)] : []))
  if (ask !== null && passkeys.length === 0) throw Object.assign(new Error('APPROVAL_NOBODY: nobody of this log could approve anything: it takes a passkey that signs here'), { code: 'APPROVAL_NOBODY' })
  const of = passkeys.map(deviceSubjectOf), devices = Object.keys(signers.devices)
  const rules = (at: Place, may: readonly Held[]): readonly Rule[] => {
    if (ask === null) return []
    // A way for each passkey, by its key: a rule that names a key means that key, whoever's it is, and in a group it could be one of somebody's others
    const asGroup = group ? [agree({ of: SIGNERS, need: 'signers' })] : [], by = (key: Who, from = {}) => agree({ of: key, need: 1, keys: ['passkey'], together: true, ...from })
    const first: Rule = { at, may, ways: [...of.map(key => by(key, { from: ask.origin })), ...asGroup] }
    if (ask.need === undefined) return [first]
    if (devices.length === 0 && of.length < 2) throw Object.assign(new Error('APPROVAL_NOBODY: nobody could approve anything: it takes a second key of the owner'), { code: 'APPROVAL_NOBODY' })
    // Rules beside the first one, which asks for the window, ask for the second key: a device that signs for the log, which no window has, or any passkey but this one. All of
    // them hold together, so without a device it takes two passkeys
    const device = devices.length === 0 ? [] : [agree({ of: SIGNERS, need: 1, keys: ['device'], together: true })]
    return [first, ...of.map((key): Rule => ({ at, may, ways: [...device, ...of.filter(other => other !== key).map(other => by(other)), ...asGroup] }))]
  }
  const windowsAt = (at: Place, may: readonly Held[]): readonly RuleRow[] =>
    (regs.ruleAt.get(at) ?? []).flatMap(id => regs.rules.get(id) ?? []).filter(rule => rule.may.join() === may.join() && asksWindow(rule)).sort((a, b) => a.ways.length - b.ways.length || (sameRule(a) < sameRule(b) ? -1 : 1))
  const put = (at: Place, may: readonly Held[], wanted: readonly Rule[]): readonly AuthorityAssertion[] => {
    const have = [...windowsAt(at, may)], left = wanted.filter(rule => {
      const same = have.findIndex(row => sameRule(row) === sameRule(rule))
      if (same >= 0) have.splice(same, 1)
      return same < 0
    })
    return [...left.map((rule, i) => ruleStatement({ ...rule, ...(have[i] === undefined ? {} : { instead: have[i].id }) })), ...have.slice(left.length).map(({ id }) => ({ relation: 'end', id }) as const)]
  }
  const places = [...new Set(on)].sort(), isBranch = (at: Place): boolean => /(?:^| )branch [^ ]+$/u.test(at), isTopic = (at: Place): boolean => at !== '/' && !at.includes(' ')
  const all = [...new Set([...places, ...regs.ruleAt.keys()])]
  /** The rules that stand elsewhere for guarded places, each once for all of them: which place, and about what. */
  const beside: readonly (readonly [at: Place, may: Held, needs: (at: Place) => boolean])[] = [
    ['/', 'route', isBranch], ['/', 'sources', isTopic],
    // What was written is taken back in its whole domain, as an id alone doesn't say which topic it is of. The act is held back and not `moderate`: giving somebody that word takes no approval
    ...[...new Set(places.flatMap(at => (isTopic(at) && !isTemplate(at) && regs.domainOf(at) !== at ? [regs.domainOf(at)] : [])))].map(name => [name, 'withdraw', (at: Place) => isTopic(at) && !isTemplate(at) && at !== name && regs.domainOf(at) === name] as const),
  ]
  const stillNeeds = (needs: (at: Place) => boolean): boolean => all.some(at => needs(at) && (places.includes(at) ? ask !== null : windowsAt(at, GUARDED).length > 0))
  const changes = [
    ...places.flatMap(at => put(at, GUARDED, rules(at, GUARDED))),
    ...beside.flatMap(([at, may, needs]) => (!places.some(needs) || (ask === null && stillNeeds(needs)) ? [] : put(at, [may], rules(at, [may])))),
  ]
  const out = ask === null || group ? [] : passkeys.filter(key => !regs.devices.has(key))
  return {
    lets: out.flatMap(key => lettingIn(key, [{ may: [roleMay('owner')], at: '/' }], { keyring: 'approval', hostHeld: false })),
    changes,
  }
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
