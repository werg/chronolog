import { expect, it } from 'vitest'
import { bytesToHex, principalIdHexSync } from '@chronolog/canonical'
import { generateSigningKeyPair, type JsonValue } from '@chronolog/protocol'
import { standardSandbox } from './standard-sandbox.fixture.js'

// Who reads and writes a branch, and which one somebody gets, is in packages/protocol/src/branch-rights.test.ts, and what the programs make of it in guests.test.ts

it('publications name people by the ids of their keys, and by nothing else, and ask the log who reads', async () => {
  const admin = await generateSigningKeyPair(), member = await generateSigningKeyPair()
  const adminId = principalIdHexSync(admin.publicKeyBytes), memberId = principalIdHexSync(member.publicKeyBytes), stranger = 'e'.repeat(64)
  const vm = await standardSandbox({}, { [adminId]: ['bind', 'write', 'read'], [memberId]: ['write', 'read'] })
  const run = (input: JsonValue) => vm.reduce('$publications', adminId, input)
  const ask = (kind: string, principal: JsonValue, branch = 'personal') => vm.query('$publications', { kind, branch, principal })
  try {
    for (const branch of ['main', 'personal']) expect(await run({ action: 'configureBranch', branch, label: branch })).toMatchObject({ ok: true })
    expect(await run({ action: 'setRoute', target: `pid:${memberId}`, branch: 'personal' })).toMatchObject({ ok: true })
    const state = vm.topic('$publications') as { branches: Record<string, object>; routes: Record<string, string> }
    expect(state.branches['personal']).toEqual({ name: 'personal', label: 'personal', revision: 0, current: null, history: [] })
    expect(state.routes).toEqual({ [`pid:${memberId}`]: 'personal' })
    for (const key of [bytesToHex(member.publicKeyBytes), memberId.slice(2), memberId.toUpperCase(), 'zz' + memberId.slice(2)]) {
      expect(await run({ action: 'setRoute', target: `pid:${key}`, branch: 'personal' })).toMatchObject({ ok: false, code: 'invalid_route_target' })
    }
    expect(await ask('canRead', { keys: [memberId] })).toEqual({ allowed: true })
    // An account is known to the log, and not to a program
    for (const who of [{ keys: [stranger] }, { accountId: 'member' }, {}]) expect(await ask('canRead', who)).toEqual({ allowed: false })
    expect(await ask('resolveBranch', { keys: [memberId] })).toEqual({ branch: 'personal', defaultBranch: 'main', personalized: true, readable: ['main', 'personal'] })
    expect(await ask('resolveBranch', { keys: [stranger] })).toEqual({ branch: null, defaultBranch: 'main', personalized: false, readable: [] })
  } finally { vm.dispose() }
})
