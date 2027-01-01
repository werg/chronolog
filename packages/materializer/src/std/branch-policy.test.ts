import { describe, expect, it } from 'vitest'
import { bytesToHex, principalIdHexSync } from '@chronolog/canonical'
import { generateSigningKeyPair, type JsonValue } from '@chronolog/protocol'
import { standardSandbox } from './standard-sandbox.fixture.js'
import { branchAdmissionFromMembers, branchAdmissionOf, branchAttestedAccount, branchAttestedGroups, branchWriteAllowed, type BranchAdmissionMemberLike } from '@chronolog/protocol/branch-policy'

interface Context { topic(name: string): unknown; can(word: string, asking?: { readonly at?: string; readonly who?: string }): boolean }
const attestedBranchGroups = (principal: { keys: string[] }, members: readonly BranchAdmissionMemberLike[]) => branchAttestedGroups(branchAdmissionFromMembers(members), principal)

describe('ML-DSA-65 branch identities', () => {
  it('a host reads attested accounts and groups from admitted records; a reducer reads no topic and knows who may bind, and no more', () => {
    const key = 'ab'.repeat(32)
    const member: BranchAdmissionMemberLike = { id: key, accountId: 'owner', groups: ['github-team:Example/Review'] }
    const host = branchAdmissionFromMembers([member])
    expect(branchAttestedAccount(host, key)).toBe('owner')
    expect([...attestedBranchGroups({ keys: [key] }, [member])]).toEqual(['github-team:example/review'])
    const other = key.slice(0, -2) + 'cd'
    expect(branchAttestedAccount(host, other)).toBeNull()
    expect(attestedBranchGroups({ keys: [other] }, [member])).toEqual(new Set())
    // A page log's reducer context has no admitted records: the reducer view never reads a topic
    const topics: string[] = []
    const ctx: Context = { topic: name => { topics.push(name); return { members: { [key]: member } } }, can: (word, asking) => word === 'bind' && asking?.who === key }
    const reducer = branchAdmissionOf(ctx)
    expect(reducer.binds(key)).toBe(true)
    expect(reducer.binds(other)).toBe(false)
    expect(branchAttestedAccount(reducer, key)).toBeNull()
    expect(branchAttestedGroups(reducer, { keys: [key] })).toEqual(new Set())
    expect(topics).toEqual([])
  })

  it('a branch is written by whoever may bind, here or at the branch, and a restricted one by whom its policy lists', () => {
    const [author, other] = ['ab'.repeat(32), 'cd'.repeat(32)]
    /** `held`: the author's rights, as `word` where the program runs or `word@place`. */
    const write = (policy: unknown, ...held: string[]) => {
      const ctx: Pick<Context, 'can'> = { can: (word, asking) => (asking?.who ?? author) === author && held.includes(asking?.at === undefined ? word : `${word}@${asking.at}`) }
      return branchWriteAllowed(ctx, branchAdmissionOf(ctx), author, policy, 'main')
    }
    const restricted = (more: object) => ({ write: { mode: 'restricted', ...more } }), yes = { ok: true }
    for (const policy of [undefined, { write: { mode: 'bind' } }, restricted({})]) {
      for (const held of ['bind', 'bind@branch:main']) expect(write(policy, held)).toEqual(yes)
      expect(write(policy, 'bind@branch:other', 'write')).toMatchObject({ ok: false })
    }
    expect(write(undefined)).toEqual({ ok: false, lacks: { word: 'bind', at: 'branch:main' } })
    expect(write(restricted({}))).toEqual({ ok: false, code: 'branch_write_forbidden' })
    // A list counts only in a restricted branch
    expect(write({ write: { mode: 'bind', keys: [author] } })).toMatchObject({ ok: false })
    expect(write(restricted({ keys: [author] }))).toEqual(yes)
    expect(write(restricted({ keys: [other] }))).toMatchObject({ ok: false })
    // A word counts at the branch; `ctx.can` says whether what is held here holds there
    expect(write(restricted({ words: ['app.editor'] }), 'app.editor@branch:main')).toEqual(yes)
    expect(write(restricted({ words: ['app.editor'] }), 'app.editor@branch:other')).toMatchObject({ ok: false })
    expect(write({ ...restricted({}), owner: { key: author } })).toEqual(yes)
  })

  it('takes owner, writers, readers and routes of a publication by the ids of their keys, and nothing else', async () => {
    const admin = await generateSigningKeyPair(), member = await generateSigningKeyPair()
    const adminId = principalIdHexSync(admin.publicKeyBytes), memberId = principalIdHexSync(member.publicKeyBytes)
    const vm = await standardSandbox({}, { [adminId]: ['bind', 'write', 'read'], [memberId]: ['write', 'read'] })
    const run = (input: JsonValue) => vm.reduce('$publications', adminId, input)
    const policy = { kind: 'personal', owner: { key: memberId }, write: { mode: 'restricted', keys: [memberId] }, read: { mode: 'restricted', keys: [memberId] } }
    try {
      expect(await run({ action: 'configureBranch', branch: 'personal', policy })).toMatchObject({ ok: true })
      expect(await run({ action: 'setRoute', target: `pid:${memberId}`, branch: 'personal' })).toMatchObject({ ok: true })
      const state = vm.topic('$publications') as { branches: Record<string, { policy: JsonValue }>; routes: Record<string, string> }
      expect(state.branches.personal!.policy).toMatchObject(policy)
      expect(state.routes[`pid:${memberId}`]).toBe('personal')
      for (const key of [bytesToHex(member.publicKeyBytes), memberId.slice(2), memberId.toUpperCase(), 'zz' + memberId.slice(2)]) {
        for (const invalid of [{ ...policy, owner: { key } }, { ...policy, write: { mode: 'restricted', keys: [key] } }, { ...policy, read: { mode: 'restricted', keys: [key] } }]) {
          expect(await run({ action: 'configureBranch', branch: 'personal', policy: invalid })).toMatchObject({ ok: false, code: 'invalid_branch_policy' })
        }
        expect(await run({ action: 'setRoute', target: `pid:${key}`, branch: 'personal' })).toMatchObject({ ok: false, code: 'invalid_route_target' })
      }
    } finally { vm.dispose() }
  })
})
