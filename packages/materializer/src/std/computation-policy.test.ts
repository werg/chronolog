import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { generateSigningKeyPair, type JsonValue } from '@chronolog/protocol'
import { standardSandbox } from './standard-sandbox.fixture.js'

/** No admission preset can turn signature provenance into computation authority. */
describe('mandatory computation verification across admission presets', () => {
  it.each(['openAdmission', 'attestedAdmission', 'multisigAdmission'] as const)('%s rejects obsolete snapshot authority settings', async preset => {
    const admin = await generateSigningKeyPair()
    const pk = bytesToHex(admin.publicKeyBytes)
    const member = { publicKey: pk, reader: true, writer: true, administrator: true, publisher: true }
    const state: Record<string, JsonValue> = preset === 'openAdmission'
      ? { admins: [pk], members: {} }
      : preset === 'attestedAdmission' ? { members: { [pk]: member }, admission: null } : { signers: [pk], threshold: 1, members: { [pk]: member } }
    const vm = await standardSandbox({ $admission: state }, preset)
    try {
      expect(await vm.query('$admission', { kind: 'snapshotTrust' })).not.toHaveProperty('snapshotTrust')
      expect(await vm.reduce('$admission', pk, { action: 'setSnapshotTrust', mode: 'administrators' })).toMatchObject({ ok: false })
      expect(vm.topic('$admission')).toEqual(state)
      expect(await vm.query('$admission', { kind: 'snapshotTrust' })).not.toHaveProperty('snapshotTrust')
    } finally { vm.dispose() }
  })
})
