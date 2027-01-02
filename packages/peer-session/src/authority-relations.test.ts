import { readFileSync, writeFileSync } from 'node:fs'
import { GUEST, type Power } from '@chronolog/authority'
import { bytesToHex, principalIdHexSync, sha256Sync, utf8, type KeyHex, type PrincipalId } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import { describe, expect, it, vi } from 'vitest'
import { readStatement, writeStatement } from './authority-relations.js'
import { circleId } from './circles.js'
import { acceptMessage, joinAttestationMessage } from './authority-credentials.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { lawId, type Law } from './laws.js'

/**
 * One statement and more of each relation, for readers in other languages: `fields` with bytes as { hex }, and `bytes`, the canonical CBOR
 * of [relation, fields] as an entry has it. `STATEMENT_VECTORS=write` writes the file anew.
 */
const FILE = new URL('../vectors/statements-v1.json', import.meta.url)

const hash = (name: string): string => bytesToHex(sha256Sync(utf8(name)))
const some = (length: number, fill: number): string => bytesToHex(new Uint8Array(length).fill(fill))
const whole = some(1952, 7), id = principalIdHexSync(new Uint8Array(1952).fill(7))
const [ann, ben, log, entry] = ['ann', 'ben', 'log', 'entry'].map(hash) as [PrincipalId, PrincipalId, string, string]
const MODULE = `cas:sha256-${hash('program')}`, T0 = 1_800_000_000_000
const program = { module: MODULE, exportName: 'default', imports: { 'app/more': MODULE }, builtins: {} }
const attested = { issuerHex: whole, issuedAtMs: T0, expiresAtMs: T0 + 1, signatureHex: some(3309, 9) }
const step = { number: 2, hash: hash('step') }
const sampleLaw: Law = { checker: hash('checker'), asks: ['before', 'after'], shell: null, of: 'whole' }
const sampleLawId = lawId(sampleLaw)
const gift: Power = { who: GUEST, may: ['role:reader'], at: '/' }, loan: Power = { who: GUEST, may: ['*'], at: 'notes', until: T0, from: 'me' }
const share = { encapsulatedKeyHex: some(1088, 1), ciphertextHex: some(48, 2) }

type Relation = AuthorityAssertion['relation']
type Fields<A> = A extends unknown ? Omit<A, 'relation'> : never
/** One without a statement does not compile. */
const SAID: { readonly [R in Relation]: readonly Fields<Extract<AuthorityAssertion, { readonly relation: R }>>[] } = {
  power: [
    { who: 'acct:ann', may: ['*'], at: '/' }, { who: `pid:${ann}`, may: ['read', 'role:writer'], at: 'notes', until: T0, lends: 0, laws: [hash('law')], instead: hash('power') },
    ...['@anyone', '@owner', 'grp:members', 'grp:choir', 'grp:choir@notes'].map(who => ({ who, may: ['read'], at: 'notes' })),
    { who: 'acct:agent:7', may: ['*', 'os.sudo'], at: 'notes', except: ['govern'], from: 'me' as const, tied: true as const, endsWithPerson: true as const }, { who: 'grp:choir', may: ['do:post'], at: 'branch beta', from: hash('power'), only: [{ of: 'host', any: ['a.example', 'b.example'] }, { of: 'path', any: ['docs'] }] },
    { who: 'acct:ann', may: ['write'], at: '/', only: [{ of: 'path', any: ['docs'] }, { n: 10 }, { n: 3, per: 60_000, each: 'person' as const }] },
  ],
  words: [{ at: '/', name: 'helper', may: ['read', 'write'] }, { at: 'notes', name: 'helper', may: null }],
  admit: [
    { key: ann, at: '/' }, { key: ann, at: '/', as: { account: 'ann' } }, { key: ann, at: '/', as: { keyring: 'recovery' } }, { key: ann, at: '/', as: { keyring: 'recovery', hostHeld: false } },
    { key: ann, at: 'notes', hostKeyHex: whole }, { key: ann, at: 'notes', as: { device: true } },
  ],
  agent: [{ id: 'agent:7', person: 'ann', at: '/', page: 'tendriller.dev/choir' }, { id: 'agent:7', person: null, at: 'notes' }],
  rekey: [{ id: 'agent:7', key: { keyHex: whole as KeyHex, signatureHex: some(3309, 3) } }, { id: 'agent:7', key: null }],
  revoke_device: [{ principalHex: ann }],
  revoke_keyring: [{ principalHex: ann, keeps: [] }, { principalHex: ann, keeps: [ben, log].sort() }],
  group_member: [{ at: '/', group: 'grp:choir', member: 'acct:ann', until: T0 }, { at: 'notes', group: 'grp:choir', member: `pid:${ann}`, remove: true }, { at: 'notes', group: 'grp:choir', member: 'grp:tenors@notes' }],
  group: [
    { at: '/', group: 'grp:accounts', filled: { signIn: true } }, { at: '/', group: 'grp:acme', filled: { signIn: true, org: 'github-org:acme' } }, { at: '/', group: 'grp:work', filled: { signIn: true, org: '*' } },
    { at: 'notes', group: 'grp:guests', filled: { log: 'home@notes', audience: 'admins@choir' } }, { at: '/', group: 'grp:testers', filled: { link: 'a7' } }, { at: 'notes', group: 'grp:choir', filled: 'by hand' },
  ],
  join: [{}, { attestation: { accountId: 'ann', ...attested } }, { attestation: { accountId: 'ann', ...attested, groups: ['github:org/a', 'github:org/b'], inviteId: hash('invite') } }, { attestation: { accountId: 'ann', ...attested, agent: { lends: [loan, { ...loan, at: '/', may: ['read'] }], page: 'tendriller.dev/choir' } } }],
  hosts: [{ hosts: [{ address: 'https://one.test/log', keeps: 'all', key: ann }, { address: 'https://files.test/', keeps: 'content' }] }, { hosts: null }],
  rule: [
    { at: '/', may: ['govern'], ways: [{ agree: { of: 'grp:board', need: 2 } }], fixed: true },
    { at: 'notes', may: ['*'], ways: ['here', 'above'], instead: hash('rule') },
    { at: `keys ${hash('team')}`, may: ['admit'], ways: [] },
    { at: '/', may: ['admit'], to: 'grp:work', ways: [{ agree: { of: 'grp:members', need: { part: [2, 3], of: 'voices' }, least: 2, voteMs: 3_600_000, waitMs: 60_000, keys: ['passkey'], stop: 'acct:ann' } }] },
    { at: '/', may: ['govern'], ways: [{ agree: { of: 'grp:signers', need: 'signers', fallback: 'grp:guards', waitMs: 60_000 } }] },
    { at: 'source', may: ['bind', 'release'], ways: ['above', { agree: { of: `pid:${ann}`, need: 1, acts: ['release'], together: true, from: 'https://home.example', notAuthor: true } }] },
    { at: 'games/*', may: ['moderate'], ways: [{ agree: { of: 'grp:team', need: 1, each: 'agent' } }, { agree: { of: 'grp:team', need: 3, waitMs: 60_000, votes: 'council' } }] },
  ],
  end: [{ id: hash('rule') }, { madeBy: ann, since: T0 }],
  signers_rule: [{ rule: { need: 2, by: [ann], waitMs: 60_000 } }, { rule: null }],
  history_retention: [{ at: '/', retention: { keep: 'auto', minAgeMs: 86_400_000 } }, { at: 'notes', retention: null }],
  ban: [{ subject: 'acct:ann', banned: true }, { subject: `pid:${ann}`, banned: false }],
  remove_person: [{ at: '/', who: { account: 'ann' } }, { at: 'notes', who: { seat: ['home@notes', 7] } }],
  audience: [{ at: '/', name: 'editors', may: ['crm.sales', 'write'] }, { at: 'notes', name: 'editors', may: null }],
  signers_ask: [{ changes: [{ admit: ann, lists: { closings: 1 } }, { by: [], waitMs: 0 }], step }],
  signers_say: [{ ask: hash('ask'), word: { yes: true }, step }],
  stands: [{ from: T0, number: some(32, 4) }],
  present: [{ from: T0, there: new Uint8Array([5]), numbers: new Uint8Array(32).fill(4) }, { from: T0, there: new Uint8Array(), numbers: new Uint8Array() }],
  refresh: [{ people: ['acct:ann', `pid:${ben}`] }],
  seat_secret: [{ changingHex: hash('a'), lastingHex: hash('b') }, { changingHex: hash('a'), lastingHex: null }],
  new_seat: [{ person: 'acct:ann' }],
  withdraw: [{ domain: 'app', factIds: [entry] }, { domain: 'app', factIds: [entry], sealings: [{ factId: entry, digests: [hash('sealing 1'), hash('sealing 2')].sort() }], requests: [{ factId: entry, shown: { group: new Uint8Array(32), epoch: new Uint8Array(32).fill(2), nonce: new Uint8Array(24).fill(3), ciphertext: new Uint8Array(40).fill(4) } }] }],
  hide: [{ domain: 'app', height: 7, factIds: [entry] }],
  invite: [{ publicKeyHex: whole, people: 1, until: T0, gives: [gift] }, { publicKeyHex: whole, people: 30, until: T0, gives: [gift, { ...gift, may: ['write'], at: 'notes', until: T0 }], accountDigest: hash('ann') }],
  redeem: [{ inviteId: hash('invite'), signatureHex: some(3309, 3) }],
  group_epoch: [{ group: 'team', epoch: hash('key'), pseudonyms: [] }, { group: 'team', epoch: hash('key'), pseudonyms: [], left: hash('gone') }, { group: 'team', epoch: hash('key'), pseudonyms: [], number: 3 }],
  group_pseudonyms: [{ group: 'team', epoch: hash('key'), pseudonyms: [hash('p')] }],
  source: [{ at: '/', name: 'home', rule: { of: [new Uint8Array(32).fill(5), 'authority'], at: [['seats'], ['audience'], ['registers']], stronger: 'stop' } }, { at: 'notes', name: 'home', rule: { of: [new Uint8Array(32).fill(5), 'authority'] } }, { at: '/', name: 'home', rule: null }],
  seated: [{ source: 'home', audience: 'admins', people: [{ deviceHex: ann, seat: 7, cohort: 12, until: 29_000_000, slots: new Uint8Array(80).fill(4) }] }],
  bind: [{ topics: ['notes'], ...program, interpreter: 'quickjs', initialState: { n: [1, 'a', null] } }, { topics: ['notes'], ...program, interpreter: 'quickjs', config: { fee: 1 }, initialState: null, words: { 'crm.sales': { label: 'Sales' }, 'crm.pay': { lend: 'never' }, 'crm.see': {} } }],
  rebind: [
    { topics: ['notes'], ...program, interpreter: 'quickjs', from: { programHash: hash('program'), revision: 0 } },
    { topics: ['notes'], ...program, interpreter: 'quickjs', from: { programHash: hash('program'), revision: 0 }, initialState: null, words: { 'crm.pay': { lend: 'once' } } },
  ],
  wrap_key: [{ wrapKeyHex: some(1184, 4) }],
  member_wrap_key: [{ principalHex: ann, wrapKeyHex: some(1184, 4) }],
  release: [{ branch: 'main', treeRoot: MODULE, entry: 'index.html', files: { 'index.html': { hash: hash('file'), size: 1, type: 'text/html' } } }, { branch: 'main', treeRoot: MODULE, entry: 'index.html', files: { 'index.html': { hash: hash('file'), size: 1, type: 'text/html' } }, replaces: hash('release') }],
  unrelease: [{ branch: 'main' }],
  route: [{ key: `pid:${ann}`, branch: 'main' }, { key: 'default', branch: null }],
  answer_join: [{ key: ann, yes: true }, { key: ann, yes: true, gives: [gift] }, { key: ann, yes: false }],
  propose: [{ nonce: some(16, 5), expiresAtMs: T0, assertions: [{ relation: 'power', who: 'acct:ann', may: ['role:admin'], at: '/' }, { relation: 'revoke_device', principalHex: ann }] }, { nonce: some(16, 5), expiresAtMs: T0, assertions: [{ relation: 'end', id: hash('rule') }], at: 'notes', fallback: true }],
  voice: [{ proposalId: hash('proposal'), says: 'yes' }, { proposalId: hash('proposal'), says: 'stop' }, { proposalId: hash('proposal'), says: { for: hash('voter') } }],
  carry_out: [{ proposalId: hash('proposal') }],
  withdraw_proposal: [{ proposalId: hash('proposal') }],
  guardians: [{
    guardians: { threshold: 1, keyringHex: ann, keyringWrapKeyHex: some(1184, 4), delayMs: 0, guardians: [{ principalHex: ben, wrapKeyHex: some(1184, 5), shareIndex: 1, shareCommitment: hash('share'), sealedShare: share, label: 'Ben' }] },
  }, { guardians: null }],
  recovery_request: [{ wrapKeyHex: some(1184, 4), commitments: Array.from({ length: 16 }, (_, i) => hash(`number ${i}`)) }, { wrapKeyHex: some(1184, 4), commitments: Array.from({ length: 16 }, () => hash('number')), label: 'new laptop', attestation: attested }],
  recovery_number: [{ deviceHex: ann, guardianHex: ben, valueHex: hash('value') }],
  recovery_share: [{ principalHex: ann, sealedShare: share }],
  cancel_recovery: [{ principalHex: ann }],
  recover: [{ principalHex: ann }],
  display_name: [{ displayName: 'Ann' }, { displayName: null }],
  circle: [{ circle: circleId(ann, '01'.repeat(16)), keepers: [ann], members: [], gone: [] }, { circle: circleId(ann, '01'.repeat(16)), keepers: [], members: [ben], gone: [ann] }],
  settings: [
    { topic: 'app', order: { verifier: 'anchor-quorum', policy: { signers: { keys: [id] }, quorum: 'majority', quietMs: 1, intervalMs: 1, maxFutureSkewMs: 1 } } },
    { topic: '/', readers: { group: hash('team') }, authorTime: 'sealed', limits: { fuel: 1000, guests: { perKey: 3 }, proposals: 16 }, allows: ['quickjs'], rulesMs: 60_000 },
    { topic: 'app', limits: { fuel: null, guests: null }, rulesMs: null },
  ],
  registry_entry: [{ at: '/', registry: 'interpreter', name: 'other-js', ref: MODULE, profile: 'p' }, { at: 'notes', registry: 'proof', name: 'own', ref: MODULE, profile: 'p', body: new Uint8Array([1, 2]) }],
  law_policy: [{ at: '/', policy: { liars: 1, checkers: 'grp:checkers' } }, { at: 'notes', policy: { liars: 0, checkers: `pid:${ann}` } }, { at: 'notes', policy: null }],
  law_commit: [{ at: '/', program: hash('prog'), law: hash('law'), commitment: hash('commit') }],
  law_show: [
    { at: 'notes', program: hash('prog'), law: sampleLawId, lawSpec: sampleLaw, by: 'proof', from: hash('proof'), output: hash('out') },
    { at: '/', program: hash('prog'), law: hash('law'), by: 'claims', from: hash('proof'), marks: hash('marks'), claims: [{ checker: whole as KeyHex, signatureHex: some(3309, 6) }] },
    { at: '/', program: hash('prog'), law: hash('law2'), by: 'lemma', from: hash('law') },
  ],
  law_convict: [{ at: 'notes', program: hash('prog'), law: hash('law'), proof: hash('proof'), reason: 'wrong marks', refuters: [whole as KeyHex], signatures: [some(3309, 7)] }],
}

const all = Object.entries(SAID).flatMap(([relation, said]) => said.map(fields => ({ relation, ...fields }) as AuthorityAssertion))
/** As it comes out of an entry. */
const sent = (statement: unknown): readonly [string, Record<string, unknown>] => decodeKernelCbor(encodeKernelCbor(statement)) as [string, Record<string, unknown>]
/** The assertion with every person by the id of their key, except where a whole key is meant. */
const byIds = (a: AuthorityAssertion): unknown => JSON.parse(JSON.stringify(a, (k, v: unknown) => (v === whole && ['principalHex', 'keyringHex'].includes(k) ? id : v)))

describe('how the authority\'s statements are written', () => {
  it('reads what it writes, people by the ids of their keys', () => {
    for (const a of all) {
      const statement = writeStatement(a), [relation, fields] = sent(statement)
      const read = readStatement(relation, fields)
      expect(JSON.parse(JSON.stringify(read))).toEqual(byIds(a))
      expect(encodeKernelCbor(writeStatement(read as AuthorityAssertion))).toEqual(encodeKernelCbor(statement))
    }
  })

  it('reads one form only: nothing unknown, nothing missing, nothing of another kind, and nothing written twice', () => {
    const others: readonly unknown[] = [null, false, true, 0, -1, 1.5, 2 ** 53, '', 'x', ann, `pid:${ann}`, whole, new Uint8Array(0), new Uint8Array(31), new Uint8Array(33), [], [[]], {}, { a: 1 }]
    /** A statement that is read has to come out as the same bytes. */
    const same = (relation: string, fields: unknown, what: string) => {
      const read = readStatement(relation, fields)
      if (read !== null) expect([what, bytesToHex(encodeKernelCbor(writeStatement(read as AuthorityAssertion)))]).toEqual([what, bytesToHex(encodeKernelCbor([relation, fields]))])
      return read
    }
    for (const a of all) {
      const [relation, fields] = sent(writeStatement(a))
      expect([relation, readStatement(relation, { ...fields, more: 1 })]).toEqual([relation, null])
      for (const none of [null, undefined, [], [fields], 'x', new Uint8Array(1)]) expect(readStatement(relation, none)).toBeNull()
      for (const name of Object.keys(fields)) {
        const { [name]: value, ...without } = fields
        same(relation, without, `${relation} without ${name}`)
        for (const other of others) same(relation, { ...fields, [name]: other }, `${relation}.${name}: ${JSON.stringify(other)}`)
        // Bytes are never text, and a list has no other order and nothing twice
        if (value instanceof Uint8Array) expect([relation, name, readStatement(relation, { ...fields, [name]: bytesToHex(value) })]).toEqual([relation, name, null])
        if (Array.isArray(value) && value.length > 0) {
          same(relation, { ...fields, [name]: [...value, value.at(-1)] }, `${relation}.${name} twice`)
          same(relation, { ...fields, [name]: [...value].reverse() }, `${relation}.${name} reversed`)
        }
        // Within what a field is made of too
        if (value !== null && typeof value === 'object' && !Array.isArray(value) && !(value instanceof Uint8Array)) for (const inner of Object.keys(value)) {
          for (const other of others) same(relation, { ...fields, [name]: { ...value, [inner]: other } }, `${relation}.${name}.${inner}: ${JSON.stringify(other)}`)
        }
      }
    }
    for (const relation of ['nothing', '', 'constructor', '__proto__', null, 1]) expect(readStatement(relation, {})).toBeNull()
  })

  it('reads no power, name or admission that means nothing', () => {
    const reads = (a: object): boolean => { const [relation, fields] = sent(writeStatement(a as AuthorityAssertion)); return readStatement(relation, fields) !== null }
    const to = { relation: 'power', who: 'acct:ann', may: ['read'], at: 'notes' }
    expect([to, { ...to, from: 'me' }].map(reads)).toEqual([true, true])
    expect([{ ...to, who: GUEST }, { ...to, tied: true }, { ...to, may: ['vouch'] }, { ...to, may: ['role:writer'], from: 'me' }].map(reads)).toEqual([false, false, false, false])
    // At a place nobody says whose a key is, or what is for the whole log
    expect([{ account: 'ann' }, { keyring: 'recovery' }, { device: true }].map(as => reads({ relation: 'admit', key: ann, at: 'notes', as }))).toEqual([false, false, true])
    expect(reads({ relation: 'words', at: 'notes', name: 'helper', may: ['host'] })).toBe(false)
    // How somebody came into a group is no name for them, and a group is named without the place where it is said
    expect(['@signed-in', '@joined', 'org:github-org:acme', 'from:home/admins', 'link:a7', 'grp:signers', 'grp:members@notes'].map(who => reads({ ...to, who }))).toEqual(Array(7).fill(false))
    const fills = { relation: 'group', at: 'notes', group: 'grp:choir', filled: { signIn: true } }
    expect([fills, { ...fills, group: 'grp:choir@notes' }, { ...fills, group: 'grp:members' }, { ...fills, filled: { signIn: false } }, { ...fills, filled: { link: 'a 7' } }, { ...fills, filled: 'by nobody' }].map(reads)).toEqual([true, false, false, false, false, false])
    expect([['role:writer'], ['*'], []].map(may => reads({ relation: 'audience', at: '/', name: 'editors', may }))).toEqual([false, false, false])
    const invite = { relation: 'invite', publicKeyHex: whole, people: 1, until: T0 }
    expect([[to], [loan], []].map(gives => reads({ ...invite, gives }))).toEqual([false, false, false])
    expect(reads({ relation: 'answer_join', key: ann, yes: false, gives: [gift] })).toBe(false)
    expect([[gift], [loan]].map(lends => reads({ relation: 'join', attestation: { accountId: 'ann', ...attested, agent: { lends } } }))).toEqual([false, true])
    expect(readStatement('end', { id: new Uint8Array(32), madeBy: new Uint8Array(32), since: T0 })).toBeNull()
  })

  it('reads a limit of fuel whichever module is loaded first', async () => {
    const [, fields] = sent(writeStatement({ relation: 'settings', topic: 'app', limits: { fuel: 1000 } }))
    vi.resetModules()
    await import('./domain-records.js')
    expect((await import('./authority-relations.js')).readStatement('settings', fields)).toEqual({ relation: 'settings', topic: 'app', limits: { fuel: 1000 } })
  })

  it('refuses by name what can\'t be written, before anything is signed', () => {
    expect(() => writeStatement({ relation: 'nothing' } as unknown as AuthorityAssertion)).toThrow('AUTHORITY_RELATION_UNKNOWN:nothing')
    expect(() => writeStatement({ relation: 'withdraw', domain: 'app' } as unknown as AuthorityAssertion)).toThrow('AUTHORITY_MALFORMED: withdraw')
  })

  it('has vectors for readers in other languages', () => {
    const plain = (v: unknown): unknown => v instanceof Uint8Array ? { hex: bytesToHex(v) } : Array.isArray(v) ? v.map(plain)
      : v !== null && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, plain(x)])) : v
    // What is signed outside an entry: a service's word on whose key it is, and an agent's new key for who answers for it
    const body = { logId: log, deviceHex: whole, accountId: 'ann', issuedAtMs: T0, expiresAtMs: T0 + 1 }
    const limited = { ...body, groups: ['github:org/a'], agent: { lends: [loan], page: 'choir.example' } }
    const signed = [
      ...[body, { ...body, inviteId: hash('invite') }, limited].map(b => ({ what: 'join attestation', label: 'chronolog/join-attestation/v7:', body: b, bytes: bytesToHex(joinAttestationMessage(b)) })),
      { what: 'accept', label: 'chronolog/accept/v1', body: { logId: log, job: 'agent:7', person: 'ann', key: whole }, bytes: bytesToHex(acceptMessage(log, 'agent:7', 'ann', whole)) },
    ]
    const vectors = { key: whole, id, signed, statements: all.map(a => { const [relation, fields] = writeStatement(a); return { relation, fields: plain(fields), bytes: bytesToHex(encodeKernelCbor([relation, fields])) } }) }
    if (process.env['STATEMENT_VECTORS'] === 'write') writeFileSync(FILE, `${JSON.stringify(vectors, null, 1)}\n`)
    expect(JSON.parse(readFileSync(FILE, 'utf8'))).toEqual(vectors)
  })
})
