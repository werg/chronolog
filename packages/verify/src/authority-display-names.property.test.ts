import { GUEST } from '@chronolog/authority'
import { RIGHTS_REF } from '@chronolog/authority/rights'
import { wholeCheck } from '../../peer-session/src/authority-page.fixture.js'
import { written } from '../../peer-session/src/entries.fixture.js'
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import {
  genesisSigners,
  QUICKJS_INTERPRETER_REF,
  STANDARD_WORDS_REF,
  AuthorityRegisters,
  applyAuthorityEntry,
  approvedFirst,
  SIGN_INS,
  capable,
  createAuthorityEntry,
  createLogIdentity,
  deviceSubjectOf,
  credentialNote,
  displayNameKey,
  guestNameNote,
  guestStanding,
  isJoined,
  replayAuthority,
  ruleStatement,
  signJoinAttestation,
  type AuthorityAssertion,
  type AuthorityGenesis,
  type LogPrincipalIdentity,
} from '@chronolog/peer-session'
import type { LogEntry } from '@chronolog/kernel'

const LOG = 'd'.repeat(64)
const ACCOUNTS = ['mail:ada', 'mail:bob', 'acct:owner'] as const
const NAMES = ['Ada', 'Bob', 'Zed'] as const

// Keys are slow to make: one pool for every run
const issuer = createLogIdentity()
const owner = createLogIdentity()
const devices = Array.from({ length: 4 }, () => createLogIdentity())

/** Registers as comparable data, without display names (the registers' and the join requests'), and without what names facts (the history, and who made a seat): with a name in it a fact is another one. */
function withoutNames(regs: AuthorityRegisters): string {
  const plain = (v: unknown): unknown => {
    if (v instanceof Map) return [...v.entries()].map(([k, x]) => [k, plain(x)]).sort((a, b) => String(a[0]).localeCompare(String(b[0])))
    if (v instanceof Set) return [...v].map(plain).sort()
    if (Array.isArray(v)) return v.map(plain)
    if (v !== null && typeof v === 'object') {
      return Object.fromEntries(Object.entries(v).filter(([k]) => k !== 'displayName' && !('seat' in v && (k === 'fact' || k === 'who'))).sort(([a], [b]) => a.localeCompare(b)).map(([k, x]) => [k, plain(x)]))
    }
    return v
  }
  const { displayNames: _names, history: _history, ...rest } = regs.toRecord()
  return JSON.stringify(plain(rest))
}

type Action =
  | { readonly kind: 'join'; readonly device: number; readonly account: (typeof ACCOUNTS)[number] | null; readonly wrap: boolean; readonly name: (typeof NAMES)[number] | null }
  | { readonly kind: 'approval'; readonly on: boolean }
  | { readonly kind: 'approve'; readonly device: number }
  | { readonly kind: 'decline'; readonly device: number }
  | { readonly kind: 'rename'; readonly device: number; readonly name: (typeof NAMES)[number] | null }

const action: fc.Arbitrary<Action> = fc.oneof(
  { weight: 4, arbitrary: fc.record({ kind: fc.constant('join' as const), device: fc.nat({ max: devices.length - 1 }), account: fc.option(fc.constantFrom(...ACCOUNTS), { nil: null }), wrap: fc.boolean(), name: fc.option(fc.constantFrom(...NAMES), { nil: null }) }) },
  { weight: 3, arbitrary: fc.record({ kind: fc.constant('approval' as const), on: fc.boolean() }) },
  { weight: 2, arbitrary: fc.record({ kind: fc.constantFrom('approve' as const, 'decline' as const), device: fc.nat({ max: devices.length - 1 }) }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant('rename' as const), device: fc.nat({ max: devices.length - 1 }), name: fc.option(fc.constantFrom(...NAMES), { nil: null }) }) },
)

/**
 * Layer 3: the display name a join carries never decides admission. A join fact with a trailing
 * `display_name` is accepted exactly when the same join without it is, and leaves exactly the same
 * registers apart from names. When it is accepted, the joining member's name (its account's, else
 * its key's) is the carried one if the join made it a reader, or its join request holds it if it
 * waits for approval; no other name changes. An approval gives the member its request's name, and
 * replaying the accepted facts reproduces every name.
 */
describe('join-carried display names (Layer 3)', () => {
  it('never change admission, name only the joining member, and follow a request to its approval', async () => {
    // An open page (`@anyone` writes) lets every key read at once; a signed-in one keeps keys that
    // join without an account, or while approval is required, as requests
    await fc.assert(fc.asyncProperty(fc.boolean(), fc.array(action, { minLength: 1, maxLength: 10 }), async (open, actions) => {
      const genesis: AuthorityGenesis = {
        logId: LOG, creator: owner.id, signers: genesisSigners(owner.publicKeyHex), creatorAccountId: 'acct:owner',
        rights: RIGHTS_REF, words: STANDARD_WORDS_REF, interpreter: QUICKJS_INTERPRETER_REF,
        groups: SIGN_INS,
        powers: [{ who: 'acct:acct:owner', may: ['*'], at: '/' }, { who: deviceSubjectOf(issuer.publicKeyHex), may: ['vouch'], at: '/' }, { who: 'grp:accounts', may: ['role:writer'], at: '/' }, ...(open ? [{ who: '@anyone', may: ['role:writer'], at: '/' }] : [])],
        maxAttestationSkewMs: 300_000,
      }
      let regs = AuthorityRegisters.initial(genesis)
      const history: { entry: LogEntry; timeMs: number }[] = []
      let t = 1_000
      const attempt = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[], from = regs) => {
        const fact = createAuthorityEntry({ logId: LOG, author, authorTimeMs: t, assertions })
        return { fact, res: applyAuthorityEntry(genesis, from, fact.said, t, wholeCheck) }
      }
      const commit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
        const { fact, res } = attempt(author, assertions)
        if (res.ok) {
          regs = res.registers
          history.push({ entry: fact.said, timeMs: t })
        }
        return res
      }
      const reads = (r: AuthorityRegisters, d: LogPrincipalIdentity) => capable(genesis, r, d.publicKeyHex, 'read', 'page', t)

      for (const a of actions) {
        t += 1
        if (a.kind === 'approval') {
          const there = regs.ruleAt.get('/')?.[0]
          if (a.on === (there === undefined)) commit(owner, [there === undefined ? ruleStatement(approvedFirst('unnamed')) : { relation: 'end', id: there }])
          continue
        }
        const device = devices[a.device]!
        if (a.kind === 'approve' || a.kind === 'decline') {
          const request = regs.joinRequests.get(device.id)
          // A request without an account is approved with what it gets; one with an account inherits the account's
          const res = commit(owner, [a.kind === 'approve'
            ? { relation: 'answer_join', key: device.id, yes: true, ...(request?.accountId === undefined ? { gives: [{ who: GUEST, may: ['role:writer'], at: '/' }] } : {}) }
            : { relation: 'answer_join', key: device.id, yes: false }])
          if (a.kind === 'approve' && res.ok && request?.displayName !== undefined && regs.accounts.get(device.id) === request.accountId) {
            expect(regs.displayNames.get(displayNameKey(device.id, request.accountId))).toBe(request.displayName)
          }
          continue
        }
        if (a.kind === 'rename') {
          const before = new Map(regs.displayNames)
          const res = commit(device, [{ relation: 'display_name', displayName: a.name }])
          if (!res.ok) expect(new Map(regs.displayNames)).toEqual(before)
          continue
        }
        const join: AuthorityAssertion = a.account === null
          ? { relation: 'join' }
          : { relation: 'join', attestation: { accountId: a.account, issuerHex: issuer.publicKeyHex, issuedAtMs: t, expiresAtMs: t + 60_000, signatureHex: signJoinAttestation(issuer.signingSeed, { logId: LOG, deviceHex: device.publicKeyHex, accountId: a.account, issuedAtMs: t, expiresAtMs: t + 60_000 }) } }
        const plain: AuthorityAssertion[] = [join, ...(a.wrap ? [{ relation: 'wrap_key' as const, wrapKeyHex: Buffer.from(device.wrapPublicKey).toString('hex') }] : [])]
        if (a.name === null) {
          commit(device, plain)
          continue
        }
        const unnamed = attempt(device, plain).res
        const before = regs
        const res = commit(device, [...plain, { relation: 'display_name', displayName: a.name }])
        // The name decides nothing: the same answer, the same registers apart from names
        expect(res.ok).toBe(unnamed.ok)
        if (!res.ok || !unnamed.ok) continue
        expect(withoutNames(regs)).toBe(withoutNames(unnamed.registers))
        const key = displayNameKey(device.id, regs.accounts.get(device.id))
        // A member now (on an open page every key reads, but one held for approval is no member yet)
        if (isJoined(regs, device.publicKeyHex) && reads(regs, device)) {
          expect(regs.displayNames.get(key)).toBe(a.name)
        } else {
          expect(regs.joinRequests.get(device.id)?.displayName).toBe(a.name)
          expect(regs.displayNames.get(key)).toBe(before.displayNames.get(key))
        }
        // Nobody else's name moved
        for (const [k, v] of before.displayNames) if (k !== key) expect(regs.displayNames.get(k)).toBe(v)
        for (const k of regs.displayNames.keys()) if (k !== key) expect(before.displayNames.has(k)).toBe(true)
      }
      expect(new Map(replayAuthority(genesis, history, wholeCheck).registers.displayNames)).toEqual(new Map(regs.displayNames))
    }), {
      numRuns: 40,
      // seed 102724640, path 25:2:4:3:3:4: an open page that requires approval holds a named open
      // join as a request, and the request, not the member list, takes the name
      examples: [[true, [{ kind: 'approval', on: true }, { kind: 'join', device: 0, account: null, wrap: false, name: 'Ada' }]]],
    })
  }, 300_000)
})

/**
 * Layer 3: a guest's name never decides whether or as whom it writes. A guest fact with a
 * `guest_name` part has exactly the standing of the same fact without it, plus the name when, and
 * only when, a valid sign-in credential makes it a signed-in guest; anyone's write is never named.
 */
describe('guest names (Layer 3)', () => {
  it('add only a name, and only to a signed-in guest', async () => {
    const genesisFor = (who: 'signed-in' | 'anyone'): AuthorityGenesis => ({
      logId: LOG, creator: owner.id, signers: genesisSigners(owner.publicKeyHex), creatorAccountId: 'acct:owner',
      rights: RIGHTS_REF, words: STANDARD_WORDS_REF, interpreter: QUICKJS_INTERPRETER_REF,
      groups: SIGN_INS,
      powers: [{ who: 'acct:acct:owner', may: ['*'], at: '/' }, { who: deviceSubjectOf(issuer.publicKeyHex), may: ['vouch'], at: '/' }, { who: who === 'anyone' ? '@anyone' : 'grp:accounts', may: ['role:writer'], at: 'book' }],
      maxAttestationSkewMs: 300_000,
    })
    const guestKey = devices[0]!
    await fc.assert(fc.asyncProperty(
      fc.constantFrom<'signed-in' | 'anyone'>('signed-in', 'anyone'),
      fc.constantFrom('valid', 'forged', 'other-key', 'none'),
      fc.option(fc.constantFrom(...NAMES, ' ', 'x'.repeat(65)), { nil: null }),
      fc.boolean(),
      async (who, credential, name, banned) => {
        const t = 5_000
        const signer = credential === 'forged' ? devices[1]! : issuer
        const deviceHex = credential === 'other-key' ? devices[2]!.publicKeyHex : guestKey.publicKeyHex
        const attestation = { issuerHex: issuer.publicKeyHex, issuedAtMs: t, expiresAtMs: t + 60_000,
          signatureHex: signJoinAttestation(signer.signingSeed, { logId: LOG, deviceHex, accountId: 'mail:ada', issuedAtMs: t, expiresAtMs: t + 60_000 }) }
        const command = { topic: 'book', command: 'sign', input: 1 }
        const notes = credential === 'none' ? [] : [credentialNote('mail:ada', attestation)]
        const fact = (withName: boolean) => written(guestKey, { logId: LOG, domain: 'app', at: t, commands: [command], notes: [...notes, ...(withName && name !== null ? [guestNameNote(name)] : [])] }).said
        // Who writes without joining has `write` by a power of `grp:accounts` or `@anyone` (here on the topic)
        const genesis = genesisFor(who)
        const regs = AuthorityRegisters.initial(genesis)
        if (banned) regs.banned.add('acct:mail:ada')
        const plain = guestStanding(genesis, regs, fact(false), 'book', t)
        const named = guestStanding(genesis, regs, fact(true), 'book', t)
        const { displayName, ...rest } = named ?? {}
        expect(named === undefined).toBe(plain === undefined)
        if (named !== undefined) expect(rest).toEqual(plain)
        const validName = name !== null && name.trim().length > 0 && name.length <= 64
        expect(displayName).toBe(named?.account !== null && named !== undefined && validName ? name : undefined)
      },
    ), { numRuns: 60 })
  }, 300_000)
})
