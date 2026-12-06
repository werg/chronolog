import { describe, expect, it } from 'vitest'
import { effectOwner, payment } from '../../../test/effect-fixtures.js'
import { effectPayloadDigest } from '../../protocol/src/effect-values.js'

describe('ordinary pinned effect decisions', () => {
  it('uses the pinned source query, reviewed digest and immutable release row under normal admission', async () => {
    const f = await effectOwner({ consensus: false })
    try {
      const intent = await payment(f.session), input = { effectId: intent.id, destination: 'ledger', payloadDigest: effectPayloadDigest(intent.payload) }
      const wrong = await f.effects.request({ ...input, payloadDigest: 'a'.repeat(64) }, { authorTimestampMs: 11n })
      expect(await wrong.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'effect_payload_mismatch' })
      expect((await f.session.query('effects:release', { effectId: intent.id })).value).toBeNull()
      const release = await f.effects.request(input, { authorTimestampMs: 12n })
      expect(await release.materialized()).toMatchObject({ outcome: 'accepted' })
      const retained = (await f.session.query('effects:release', { effectId: intent.id })).value
      expect(retained).toMatchObject({ effectId: intent.id, payload: intent.payload, releaseOpId: release.id })
      expect(await (await f.effects.request(input, { authorTimestampMs: 13n })).materialized()).toMatchObject({ outcome: 'accepted' })
      expect(await (await f.effects.request({ ...input, destination: 'other' }, { authorTimestampMs: 14n })).materialized())
        .toMatchObject({ outcome: 'rejected', rejectionCode: 'effect_release_conflict' })
      expect(await (await f.session.command('payment:revise', { effectId: intent.id, amount: 99 }, { authorTimestampMs: 15n })).materialized())
        .toMatchObject({ outcome: 'accepted' })
      expect((await f.session.query('effects:release', { effectId: intent.id })).value).toEqual(retained)
      const rebound = await f.session.updateReducers({ topics: { effects: { module: 'app/payment' } } })
      expect(await rebound.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'seal:reducer_locked' })
    } finally { await f.close() }
  })
})
