/** What a change among 10,000 people costs: the module's judging alone, over rows in a map, and today's whole fold of the entry beside it. */
import { QUICKJS_INTERPRETER_REF } from '../../packages/peer-session/src/program-registry.ts'
import { directCohort, isSomebody, PAGE, SIGNED_IN, UNNAMED, STANDARD_AUTHORITY_RULES_REF, STANDARD_ROLES_REF } from '@chronolog/authority'
import { blake3Sync, bytesToHex, utf8 } from '@chronolog/canonical'
import { test } from 'vitest'
import { applyAuthorityEntry, AuthorityRegisters, createAuthorityEntry, evaluationOf, type AuthorityAssertion, type AuthorityGenesis } from '../../packages/peer-session/src/datalog-authority.ts'
import { genesisSigners } from '../../packages/peer-session/src/authority-signers.ts'
import { numberCohorts } from '../../packages/peer-session/src/authority-seats.ts'
import { createLogIdentity } from '../../packages/peer-session/src/log-session.ts'
import { editsOf, Judge } from './judge.ts'
import { keyId, rowsOf } from './rows.ts'

const NOW = 1_000_000_000, LOG = 'd'.repeat(64), idOf = (n: number): string => bytesToHex(blake3Sync(utf8(`key ${n}`)))
const owner = createLogIdentity(), admin = createLogIdentity()
const genesis: AuthorityGenesis = { logId: LOG, creator: owner.id, signers: genesisSigners(owner.publicKeyHex), creatorAccountId: 'owner', authorityRules: STANDARD_AUTHORITY_RULES_REF, roles: STANDARD_ROLES_REF, interpreter: QUICKJS_INTERPRETER_REF, grants: [], trustedIssuers: [], maxAttestationSkewMs: 300_000 }
function pageOf(people: number): AuthorityRegisters {
  const regs = AuthorityRegisters.initial(genesis)
  regs.timeMs = NOW - 1
  const put = (subject: string, role: string, target: string): void => {
    regs.grants.set([subject, role, target].join('\0'), { subject, role, target })
  }
  const into = (group: string, member: string): void => { regs.groupMembers.set(`${group}\0${member}`, { group, member }) }
  regs.devices.add(owner.id); regs.accounts.set(owner.id, 'owner')
  regs.devices.add(admin.id); regs.accounts.set(admin.id, 'a0')
  put('grp:team', 'writer', PAGE); put(SIGNED_IN, 'reader', PAGE); put('grp:all', 'reader', 'topic:rooms'); into('grp:all', 'grp:team')
  for (let i = 0; i < 10; i++) put(`grp:g${i}`, 'admin', `topic:rooms/${i}`)
  for (let i = 0; i < people; i++) {
    if (i > 0) { regs.devices.add(idOf(i) as never); regs.accounts.set(idOf(i) as never, `a${i}`) }
    into('grp:team', `acct:a${i}`); into(`grp:g${i % 10}`, `acct:a${i}`)
    if (i % 10 === 0) put(`acct:a${i}`, 'writer', `topic:rooms/${i / 10 % 1000}`)
    if (i < 3) put(`acct:a${i}`, 'admin', PAGE)
  }
  regs.cuts.add('topic:vault')
  numberCohorts(regs.cohorts, [...[...regs.grants.values()].filter(g => isSomebody(g.subject)).map(g => directCohort(g.role, g.target)), 'grp:team', 'grp:all', ...Array.from({ length: 10 }, (_, i) => `grp:g${i}`), SIGNED_IN, UNNAMED])
  return regs
}
test('a change among many', () => {
  ;(globalThis as { __rights?: unknown }).__rights = undefined
  const changes: [string, AuthorityAssertion[]][] = [
    ['a grant on the page', [{ relation: 'grant', subject: 'acct:a5000', role: 'writer', target: PAGE }]],
    ['somebody into a group', [{ relation: 'group_member', group: 'grp:g3', member: 'acct:a5000' }]],
    ['a group into a group', [{ relation: 'group_member', group: 'grp:g1', member: 'grp:all' }]],
    ['a grant to a group of all (by the owner)', [{ relation: 'grant', subject: 'grp:team', role: 'writer', target: 'topic:vault' }]],
    ['a cut lifted (by the owner)', [{ relation: 'target_policy', target: 'topic:vault', inherit: true }]],
    ['ten grants in one entry', Array.from({ length: 10 }, (_, i): AuthorityAssertion => ({ relation: 'grant', subject: `acct:a${5000 + i}`, role: 'writer', target: `topic:rooms/${i}/x` }))],
  ]
  for (const people of [100, 10_000]) for (const quorum of [false, true]) {
    const regs = pageOf(people)
    if (quorum) regs.quorum = { gated: ['govern'], approvers: 'holders:govern', need: 1 }
    const rows = rowsOf(genesis, regs), judge = new Judge(), current = evaluationOf(genesis, regs)
    judge.over(rows)
    for (const [name, assertions] of changes) {
      const author = name.includes('owner') ? owner : admin, at = people === 100 ? assertions.map(a => JSON.parse(JSON.stringify(a).replace(/a50(\d\d)/gu, 'a$1')) as AuthorityAssertion) : assertions
      const said = createAuthorityEntry({ logId: LOG, author, authorTimeMs: NOW, assertions: at }).said
      const t = performance.now(), res = applyAuthorityEntry(genesis, regs, current, said, NOW), today = performance.now() - t
      if (!res.ok) { console.log(`${people} ${name}: today ${res.code} ${res.reason}`); continue }
      const edits = editsOf(rows, rowsOf(genesis, res.registers)), input = Judge.input({ author: keyId(author.id), at: NOW, along: [], facts: [], edits })
      const says = judge.judge(input), { reads, fuel } = judge, times: number[] = []
      for (let i = 0; i < 400; i++) { const a = performance.now(); judge.judge(input); times.push(performance.now() - a) }
      if (process.env['RIGHTS_WHY'] !== undefined) {
        const slow = times.map((t, i) => [t, i] as const).filter(([t]) => t > 3 * [...times].sort((a, b) => a - b)[200]!)
        console.log(`WHY ${people} ${name}: begun anew ${judge.begun}, memory ${judge.bytes >> 10} KB, slow ${slow.length}: ${slow.slice(0, 8).map(([t, i]) => `${i}:${t.toFixed(1)}`).join(' ')}`)
      }
      times.sort((a, b) => a - b)
      console.log(`${people}${quorum ? ' with a quorum' : ''} ${name}: ${says.why} ${says.what ?? ''} median ${times[200]!.toFixed(3)} ms, 99th ${times[396]!.toFixed(3)} ms, ${reads} reads, their fuel ${fuel}, ${edits.length} rows changed; today's fold without its kept engine ${today.toFixed(1)} ms`)
    }
  }
})
