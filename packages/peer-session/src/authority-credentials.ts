/** What a sign-in service, an invitation or an agent's new key signs for a key that the log doesn't know yet, and what somebody may do who has not joined. */
import { accountSubject, ANYONE, PAGE, topicTarget } from '@chronolog/authority'
import { placeOf } from '@chronolog/authority/rights'
import { bytesToHex, concatBytes, hexToBytes, KEY_SCHEME, principalOf, sha256Sync, templateOf, utf8, type KeyHex, type PrincipalId } from '@chronolog/canonical'
import { signMLDSA65Sync, throwHostFault, verifyMLDSA65Sync } from '@chronolog/crypto'
import { encodeKernelCbor, type EntryStatement, type Introducing, type LogEntry } from '@chronolog/kernel'
import { countsVoices, entersNamed, isJoined, opensWrites, waitsToEnter } from './authority-asked.js'
import { withheldFrom, type AuthorityRegisters } from './authority-registers.js'
import { agentSignIn, credential, guestName, isWritten } from './authority-relations.js'
import { actsAs, authorityStateOf, can, guestState, holdersOf, holdsWithin, namesSubject, waitingState, type AuthorityState } from './authority-rights.js'
import { nameOf, partyOf, wordOf } from './authority-rows.js'
import type { AgentKey, AuthorityGenesis, JoinAttestation, JoinAttestationBody } from './authority-statements.js'
import { deviceSubjectOf, principalOfSubject } from './authority-values.js'

const JOIN_ATTESTATION_DOMAIN = utf8('chronolog/join-attestation/v7:')

/** What a host signs in a join attestation. */
export function joinAttestationMessage(body: JoinAttestationBody): Uint8Array {
  const encoded = encodeKernelCbor({
    logId: body.logId,
    device: hexToBytes(principalOf(body.deviceHex)),
    account: body.accountId,
    issuedAtMs: body.issuedAtMs,
    expiresAtMs: body.expiresAtMs,
    groups: [...(body.groups ?? [])],
    invite: body.inviteId ?? null,
    agent: body.agent === undefined ? null : agentSignIn.write(body.agent),
  })
  const out = new Uint8Array(JOIN_ATTESTATION_DOMAIN.length + encoded.length)
  out.set(JOIN_ATTESTATION_DOMAIN, 0)
  out.set(encoded, JOIN_ATTESTATION_DOMAIN.length)
  return out
}

/**
 * A guest's sign-in credential, carried in each fact it writes as a `credential` evidence part: a
 * join attestation for its key and this log (`LogService.issueJoinAttestation`), which never makes
 * it a member. An attestation for
 * an invitation (`inviteId`) is no credential: it is good for that invitation's redemption only.
 */
export function credentialNote(accountId: string, attestation: JoinAttestation): EntryStatement {
  return { relation: 'credential', value: credential.write({ accountId, ...attestation }) }
}

/**
 * The name a signed-in guest writes under, carried as a `guest_name` note with its
 * credential (`validDisplayName`). Programs see it as `tx.guest.displayName`; a guest without a
 * credential (anyone's write), or one that stays anonymous, carries none.
 */
export function guestNameNote(displayName: string): EntryStatement {
  return { relation: 'guest_name', value: guestName.write({ displayName }) }
}

/** The one note of `entry` with this relation. */
function noteOf({ notes }: Pick<LogEntry, 'notes'>, relation: string): unknown {
  const found = notes.filter(note => note.relation === relation)
  return found.length === 1 ? found[0]!.value : undefined
}

/** The name an entry's guest writes under (`guestNameNote`); null when it carries none, two, or an invalid one. */
const guestNameOf = (entry: Pick<LogEntry, 'notes'>): string | null => guestName.read(noteOf(entry, 'guest_name'))?.displayName ?? null

/** The credential an entry carries (`credentialNote`), unverified; null when it carries none (or two). */
export const credentialOf = (entry: Pick<LogEntry, 'notes'>): ({ readonly accountId: string } & JoinAttestation) | null => credential.read(noteOf(entry, 'credential')) ?? null

/** Whether the log takes the word of this service for who somebody is: its key has `vouch`. A sign-in names the whole key, which the log knows by its id. */
export const vouches = (state: AuthorityState, issuerHex: string, at: number): boolean => can(state, deviceSubjectOf(issuerHex), 'vouch', PAGE, at)

// A guest writes many entries under one credential: its signature is checked once (bounded)
const VERIFIED_CREDENTIALS = new Map<string, boolean>()
function credentialVerifies({ logId }: Pick<AuthorityGenesis, 'logId'>, authorHex: string, c: { readonly accountId: string } & JoinAttestation): boolean {
  // Keyed by everything the signature covers (and the issuer): a credential is valid only as signed
  const key = bytesToHex(sha256Sync(encodeKernelCbor([logId, authorHex, c.accountId, c.issuerHex, c.issuedAtMs, c.expiresAtMs, c.groups ?? [], c.signatureHex])))
  let ok = VERIFIED_CREDENTIALS.get(key)
  if (ok === undefined) {
    ok = verifyJoinAttestation(c.issuerHex, { logId, deviceHex: authorHex, accountId: c.accountId, issuedAtMs: c.issuedAtMs, expiresAtMs: c.expiresAtMs, groups: c.groups ?? [] }, c.signatureHex)
    if (VERIFIED_CREDENTIALS.size >= 4096) VERIFIED_CREDENTIALS.delete(VERIFIED_CREDENTIALS.keys().next().value!)
    VERIFIED_CREDENTIALS.set(key, ok)
  }
  return ok
}

/** Clock-skew tolerance on guest attestation `issuedAtMs` across stateless edge PoPs (expiry remains strict). */
const GUEST_ATTESTATION_CLOCK_SKEW_MS = 30_000

/** The account that a credential names which a guest's entry or upload carries, if it holds at `timeMs` for `authorHex`. */
function guestCredential(state: AuthorityState, authorHex: string, c: ({ readonly accountId: string } & JoinAttestation) | null, timeMs: number): string | null {
  if (c === null) return null
  if (timeMs + GUEST_ATTESTATION_CLOCK_SKEW_MS < c.issuedAtMs || timeMs > c.expiresAtMs) return null
  return vouches(state, c.issuerHex, timeMs) && credentialVerifies(state.genesis, authorHex, c) ? c.accountId : null
}

/** The account that the author of `entry` signed in as with the entry itself, or null. */
export const signedInAs = (state: AuthorityState, entry: GuestEntry, timeMs: number): string | null => guestCredential(state, entry.by, credentialOf(entry), timeMs)

/** A guest's sign-in as one of its accepted guest facts carried it (`guestStanding` gave an account). */
export interface SignedInGuest {
  readonly account: string
  readonly issuedAtMs: number
  readonly expiresAtMs: number
}

/**
 * The sign-in `entry` carries, for one whose guest standing named an account (the caller has
 * checked the credential): null when it carries none.
 */
export function signedInGuestOf(entry: Pick<LogEntry, 'notes'>): SignedInGuest | null {
  const c = credentialOf(entry)
  return c === null ? null : { account: c.accountId, issuedAtMs: c.issuedAtMs, expiresAtMs: c.expiresAtMs }
}

/** Of two sign-ins of one signer, the one that lasts longer. */
export function laterSignedInGuest(a: SignedInGuest | null | undefined, b: SignedInGuest): SignedInGuest {
  return a == null || b.expiresAtMs > a.expiresAtMs ? b : a
}

/**
 * Whether a ban holds `signerHex` back: of its key, of the account its device joined under, or of
 * the account the sign-in it holds (`known`) names. It keeps nobody out of a page anyone may write
 * to: whoever is banned comes back with a new key.
 */
export function isBannedSigner(regs: AuthorityRegisters, signerHex: string, known?: SignedInGuest | null): boolean {
  if (regs.banned.size === 0) return false
  const joined = regs.accountOf(signerHex)
  return regs.banned.has(deviceSubjectOf(signerHex)) || (joined !== undefined && regs.banned.has(accountSubject(joined))) ||
    (known != null && regs.banned.has(accountSubject(known.account)))
}

/**
 * Whether a signer that is no reader may use signals as a signed-in guest at `nowMs`: the log opens
 * writes to guests, the signer's accepted guest facts carried a valid sign-in (`known`) whose
 * window holds `nowMs`, and no ban holds it back (`isBannedSigner`). The relay and every device
 * decide this alike; a signer with no such sign-in is refused.
 */
export function signedInGuestMaySignal(
  regs: AuthorityRegisters,
  signerHex: string,
  known: SignedInGuest | null | undefined,
  nowMs: number,
): boolean {
  if (!opensWrites(regs) || known == null) return false
  if (isBannedSigner(regs, signerHex, known)) return false
  return nowMs + GUEST_ATTESTATION_CLOCK_SKEW_MS >= known.issuedAtMs && nowMs <= known.expiresAtMs
}

/**
 * Whether a guest `signerHex` may send signals under `regs`: never where no power opens writes to
 * keys that have not joined (`opensWrites`), or where a ban holds it back (`isBannedSigner`); then anyone where `@anyone` holds `write`, else a signed-in guest within its
 * sign-in's window (`signedInGuestMaySignal`). The ban comes first: a page anyone may write
 * refuses a banned key's presence, drafts and live input too.
 */
export function guestMaySignal(
  regs: AuthorityRegisters,
  signerHex: string,
  known: SignedInGuest | null | undefined,
  nowMs: number,
): boolean {
  if (!opensWrites(regs)) return false
  if (isBannedSigner(regs, signerHex, known)) return false
  if (opensWrites(regs, ANYONE)) return true
  return signedInGuestMaySignal(regs, signerHex, known, nowMs)
}

/**
 * Whether a person whose devices are all removed comes in again by signing in. Where they do not (every
 * account waits, or the page has no sign-in service), a device that came back with a keyring stands above
 * the ones before it (`ReturnRegister.atMs`): nothing else would keep an old one from shutting it out.
 */
export const signsInAgain = (state: AuthorityState, at: number): boolean => entersNamed(state.regs) && holdersOf(state, 'vouch', PAGE, at).length > 0

/** Whether a join of `device` waits for an approval, in the state `signedIn` it would have as its account. */
export const joinWaits = (regs: AuthorityRegisters, signedIn: AuthorityState, device: string, at: number): boolean =>
  waitsToEnter(regs, true) || (waitsToEnter(regs, false) && !namesSubject(signedIn, device, at))

/**
 * The authority state a key that has not joined acts in, signed in as `account` (null: as none). One whose join
 * would wait for approval has the standing of a guest: nothing of what its account holds, and
 * nothing but `read` of what the whole page gives `@anyone` or a group that a sign-in fills, since those are what
 * its approval lets it have. What they are given below the page is open to guests, and what
 * names the key itself is an admitter's own decision.
 */
function visitorState(regs: AuthorityRegisters, state: AuthorityState, device: string, account: string | null, at: number): AuthorityState {
  const signedIn = guestState(state, device, account)
  return joinWaits(regs, signedIn, device, at) ? waitingState(state, device, account) : signedIn
}

/** Whether a key is an agent's or a loan's device, and so no device of a person. */
export const worksForSomebody = ({ accounts, agents, deputies }: Pick<AuthorityRegisters, 'accounts' | 'agents' | 'deputies'>, key: PrincipalId): boolean => {
  const account = accounts.get(key)
  return deputies.has(key) || (account !== undefined && agents.has(account))
}
/**
 * Whose something is that `key` begins at a place by this word: of the account it acts for, a person's or an agent's, or the key's own. What a loan's device begins is its
 * person's, and so is what is begun by a tied loan, of whom it came from first.
 */
function beginsFor(state: AuthorityState, key: string, person: string | null, word: string, target: string, at: number): string {
  const loaned = state.regs.deputies.get(principalOfSubject(key))
  const [line] = state.guest === undefined && person !== null ? state.rights.via(partyOf(key), wordOf(word), placeOf(target), at) : []
  return line?.tied === true && line.head !== null ? nameOf(line.head) : loaned !== undefined ? accountSubject(loaned.account) : person ?? key
}

/** What somebody may do with reducers that aren't the log's own (`LogRules.introduces`). */
export function introducing(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: string, account: string | null, topic: string, domain: string, at: number): Introducing {
  const joined = authorityStateOf(genesis, regs), key = deviceSubjectOf(principalHex), member = isJoined(regs, principalHex)
  const state = member ? joined : visitorState(regs, joined, key, account, at), target = topicTarget(topic)
  const person = member ? actsAs(joined, key) : account === null ? key : accountSubject(account)
  const family = templateOf(topic, domain), known = family === undefined ? undefined : regs.bindingOf(family), bound = known?.domain === domain ? known : undefined
  const owner = beginsFor(state, key, person, 'introduce', target, at), by = regs.settings.get(topic)?.by
  // The topic that a domain goes by is for whoever began it
  const free = (by === undefined || by === owner) && !countsVoices(regs, family) && !regs.isClaimed(topic, domain) && (bound === undefined || (bound.config as { readonly introduce?: unknown } | null | undefined)?.introduce === true)
  return {
    holds: can(state, key, 'introduce', target, at), free, binds: can(state, key, 'bind', target, at),
    // (not by what works for somebody, whose person looks at it first)
    owner, trusted: member && !worksForSomebody(regs, principalOf(principalHex)) && withheldFrom(regs, key) === null, key,
  }
}

/** What of an entry decides whether somebody who has not joined may write it. */
export type GuestEntry = Pick<LogEntry, 'by' | 'head' | 'notes' | 'family'>

/**
 * The author of `entry` as what it acts in it where its key has not joined: the account that the sign-in it carries names (null: none), and the state
 * that its rights are asked of. Undefined for a joined device, which acts as itself, and for an entry that no visitor makes.
 */
export function visitorOf(genesis: AuthorityGenesis, regs: AuthorityRegisters, entry: GuestEntry, timeMs: number): { readonly account: string | null; readonly state: AuthorityState } | undefined {
  // What its family may take over is its members' to write
  if (entry.family !== null || bytesToHex(entry.head.log) !== genesis.logId || isJoined(regs, entry.by)) return undefined
  const joined = authorityStateOf(genesis, regs), account = signedInAs(joined, entry, timeMs)
  return { account, state: visitorState(regs, joined, deviceSubjectOf(entry.by), account, timeMs) }
}

/**
 * How a key that has not joined may write `topic` at authority time `timeMs` (a joined device gets
 * `undefined`: it writes as itself), judged from the powers: by its key, the account its credential
 * signs it in as (a group that a sign-in fills), or `@anyone`. Where its join would wait for approval, it is a
 * guest and no more (`visitorState`).
 * - Where the page is open to it (one of those holds `write` on the page itself: an open page), its
 *   write joins the page (`joins`): it writes as a member under what it is given there, with no
 *   guest budget.
 * - Where only `write` on the topic is given (guest writes), it writes as a guest.
 * Returns `{ account, displayName?, joins? }` (`account: null` without a credential) or `undefined`.
 */
export function guestStanding(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  entry: GuestEntry,
  topic: string,
  timeMs: number,
): { readonly account: string | null; readonly displayName?: string; readonly joins?: true } | undefined {
  const visitor = visitorOf(genesis, regs, entry, timeMs)
  if (visitor === undefined) return undefined
  const { account, state } = visitor, device = deviceSubjectOf(entry.by)
  if (!can(state, device, 'write', topicTarget(topic), timeMs)) return undefined
  if (can(state, device, 'write', PAGE, timeMs)) return { account, joins: true }
  if (account === null) return { account: null }
  // A signed-in guest may write under a name it chose (or stay anonymous: none)
  const name = guestNameOf(entry)
  return { account, ...(name !== null ? { displayName: name } : {}) }
}

/**
 * Whether `authorHex`, not joined, may upload public CAS content (`putContent`) at authority time
 * `timeMs`: as `guestStanding`, holding `write` on any target. Returns the verified account (`null`
 * without a credential) or `undefined`.
 */
export function guestContentStanding(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  authorHex: string,
  rawCredential: unknown,
  timeMs: number,
): { readonly account: string | null } | undefined {
  const c = isWritten(credential, rawCredential) ? rawCredential : null
  const joined = authorityStateOf(genesis, regs), account = guestCredential(joined, authorHex, c, timeMs)
  const device = deviceSubjectOf(authorHex)
  const state = visitorState(regs, joined, device, account, timeMs)
  return holdsWithin(state, device, 'write', timeMs) ? { account } : undefined
}

const INVITE_REDEEM_DOMAIN = new TextEncoder().encode('chronolog/invite-redeem/v1\0')

/** What an invite key signs to admit one device: the log, the invite and the device. */
export function inviteRedeemMessage(body: { readonly logId: string; readonly inviteId: string; readonly deviceHex: string }): Uint8Array {
  const encoded = encodeKernelCbor({ logId: body.logId, invite: body.inviteId, device: hexToBytes(principalOf(body.deviceHex)) })
  const out = new Uint8Array(INVITE_REDEEM_DOMAIN.length + encoded.length)
  out.set(INVITE_REDEEM_DOMAIN, 0)
  out.set(encoded, INVITE_REDEEM_DOMAIN.length)
  return out
}

/** The holder of an invite's secret seed signs a device into the log. */
export function signInviteRedeem(inviteSeed: Uint8Array, body: { readonly logId: string; readonly inviteId: string; readonly deviceHex: string }): string {
  return bytesToHex(signMLDSA65Sync(inviteSeed, inviteRedeemMessage(body)))
}

/** Issuer side: sign a join attestation. Returns the signature as hex. */
export function signJoinAttestation(issuerSigningSeed: Uint8Array, body: JoinAttestationBody): string {
  return bytesToHex(signMLDSA65Sync(issuerSigningSeed, joinAttestationMessage(body)))
}

export function verifyJoinAttestation(issuerHex: string, body: JoinAttestationBody, signatureHex: string): boolean {
  try {
    return verifyMLDSA65Sync(hexToBytes(issuerHex), joinAttestationMessage(body), hexToBytes(signatureHex))
  } catch (error) {
    throwHostFault(error)
    return false
  }
}

/**
 * Whether `signerHex` may decide derivations at authority time `timeMs`: it holds `decide` on the
 * page (as a member, or with the credential its entry carries when it has not joined, `visitorState`).
 */
export function canDecideDerivation(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  signerHex: string,
  opts?: { readonly entry?: GuestEntry; readonly timeMs?: number },
): boolean {
  const key = principalOf(signerHex)
  const device = deviceSubjectOf(key)
  const timeMs = opts?.timeMs ?? regs.timeMs
  let state = authorityStateOf(genesis, regs)
  let account: string | null = null
  if (opts?.entry !== undefined) {
    if (opts.entry.by !== key || opts.entry.family !== null || bytesToHex(opts.entry.head.log) !== genesis.logId) return false
    if (!regs.accounts.has(key)) account = guestCredential(state, key, credentialOf(opts.entry), timeMs)
  }
  if (!isJoined(regs, key)) state = visitorState(regs, state, device, account, timeMs)
  else if (account !== null) {
    // A member acts for the account it says it signed in as only where that needs no approval
    const signedIn = guestState(state, device, account)
    if (!joinWaits(regs, signedIn, device, timeMs)) state = signedIn
  }
  return can(state, device, 'decide', PAGE, timeMs)
}

/** What whoever holds an agent's new key sends the person who answers for it, for `rekey`: the key, and its word for them and this agent. */
export function agentKeyOf(key: { readonly publicKeyHex: string; readonly signingSeed: Uint8Array }, logId: string, agent: string, person: string): AgentKey {
  return { keyHex: key.publicKeyHex as KeyHex, signatureHex: bytesToHex(signMLDSA65Sync(key.signingSeed, acceptMessage(logId, agent, person, key.publicKeyHex))) }
}

/** What an agent's new key signs, to show that somebody holds it: the agent's account, that of who answers for it, that key, and the log. */
export function acceptMessage(logId: string, agent: string, person: string, keyHex: string): Uint8Array {
  return concatBytes(utf8('chronolog/accept/v1'), encodeKernelCbor([logId, agent, person, KEY_SCHEME, hexToBytes(keyHex)]))
}
/** Whether an agent's new key signed that it is to be that, with this person to answer for it. */
export function acceptedBy(logId: string, agent: string, person: string, { keyHex, signatureHex }: AgentKey): boolean {
  try {
    return verifyMLDSA65Sync(hexToBytes(keyHex), acceptMessage(logId, agent, person, keyHex), hexToBytes(signatureHex))
  } catch (error) {
    throwHostFault(error)
    return false
  }
}

/**
 * Whether the page is open to key `principalHex` that has not joined, signed in as `account` (`null`:
 * anonymous): a power gives it `write` on the page itself and no join waits for approval, so its
 * first write joins the page.
 */
export function pageOpensTo(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: string, account: string | null, at: number = regs.timeMs): boolean {
  if (isJoined(regs, principalHex)) return false
  const device = deviceSubjectOf(principalHex)
  return can(visitorState(regs, authorityStateOf(genesis, regs), device, account, at), device, 'write', PAGE, at)
}
