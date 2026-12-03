import fc from 'fast-check'
import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox, type ReducerInvocationInput, type ReducerInvocationResult } from '@chronolog/materializer'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'

const SOURCE = `export default { reduce(state, tx) {
  const a = state.members[tx.payload.key], b = state.mirror[tx.payload.key];
  let immutable = false;
  try { a.reader = false; } catch (error) { immutable = error instanceof TypeError; }
  return { ok: true, state: {
    keys: [a.publicKey, a.wrapKey, a.admittedBy], writer: a.writer, label: a.label,
    mirror: [b.publicKey, b.wrapKey, b.admittedBy], attestation: [a.attested.attestation.payload.publicKey, a.attested.attestation.signature],
    exactLookup: state.members[tx.payload.other].publicKey,
    immutable, frozen: Object.isFrozen(a), own: Object.hasOwn(a, 'reader'),
    descriptor: Object.getOwnPropertyDescriptor(a, 'reader').writable,
    unknown: a.missing === undefined
  } };
} }`

async function minimumFuel(sandbox: QuickJsSandbox, input: ReducerInvocationInput): Promise<number> {
  const invoke = (maxFuel: number): Promise<ReducerInvocationResult> => sandbox.invoke({ ...input, maxFuel })
  expect((await invoke(input.maxFuel)).ok).toBe(true)
  let low = 1, high = input.maxFuel
  while (low < high) {
    const middle = Math.floor((low + high) / 2)
    const result = await invoke(middle)
    if (!result.ok && result.code === 'vm:fuel_exhausted') low = middle + 1
    else { expect(result.ok).toBe(true); high = middle }
  }
  expect(await invoke(low - 1)).toMatchObject({ ok: false, code: 'vm:fuel_exhausted' })
  return low
}

it('PQ bridge records preserve eager JSON semantics, allocation-independent fuel and lazy unrelated bytes', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const hash = await cas.put(utf8(SOURCE), [], 'private')
  await fc.assert(fc.asyncProperty(fc.record({
    suffix: fc.integer({ min: 1, max: 65535 }), writer: fc.boolean(), label: fc.string({ maxLength: 40 }),
  }), async ({ suffix, writer, label }) => {
    // Identities differ only after their first 1,950 bytes. Neither lookup nor
    // returned records may substitute a classical-size prefix or a fingerprint.
    const key = 'a'.repeat(3900) + suffix.toString(16).padStart(4, '0')
    const other = 'a'.repeat(3900) + (suffix ^ 1).toString(16).padStart(4, '0')
    const wrapKey = 'b'.repeat(2432), admittedBy = 'c'.repeat(3904)
    const member = { publicKey: key, wrapKey, admittedBy, reader: true, writer, label,
      subject: 'device', administrator: false, publisher: false,
      attested: { accountId: 'owner', subject: 'device', attestation: {
        payload: { publicKey: key, wrapKey, accountId: 'owner', subject: 'device', issuedAtMs: 5 }, signature: 'e'.repeat(6618),
      } } }
    const state = (padding: number): JsonValue => {
      // The untouched megabyte lives behind a separate child, so reading its
      // publicKey must not transfer its body or change the charged fuel.
      const members = { [key]: member, [other]: { publicKey: other, body: { padding: 'x'.repeat(padding) } } }
      return { members, mirror: members }
    }
    const input = (value: JsonValue): ReducerInvocationInput => ({
      imports: { 'app/bridge': `cas:sha256-${hash}` }, builtins: {}, moduleSpecifier: 'app/bridge',
      exportName: 'default', logId: 'ab'.repeat(32), method: 'reduce', state: value,
      payload: { key, other }, tx: { opId: '0'.repeat(64), author: key, authorTimestampMs: 5, operationId: 'bridge' },
      topics: {}, cas, casPartition: 'private', readOnly: false, executionState: null, publicOnly: false,
      maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 200_000,
    })
    const shared = state(40_000) as Record<string, JsonValue>
    const copied = { members: structuredClone(shared.members!), mirror: structuredClone(shared.mirror!) }
    const larger = state(1024 * 1024)
    expect(shared.members).toBe(shared.mirror)
    expect(copied.members).not.toBe(copied.mirror)
    const expected = { ok: true, value: expect.objectContaining({ state: {
      keys: [key, wrapKey, admittedBy], writer, label, mirror: [key, wrapKey, admittedBy], attestation: [key, 'e'.repeat(6618)],
      exactLookup: other, immutable: true, frozen: true, own: true, descriptor: false, unknown: true,
    } }) }
    const sandbox = new QuickJsSandbox()
    for (const value of [shared, copied, larger]) expect(await sandbox.invoke(input(value))).toEqual(expected)
    const fuel = await minimumFuel(sandbox, input(shared))
    expect(await minimumFuel(sandbox, input(copied))).toBe(fuel)
    expect(await minimumFuel(sandbox, input(larger))).toBe(fuel)
  }), { seed: 20261203, numRuns: 6 })
})
