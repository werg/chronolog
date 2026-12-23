import { describe, expect, it } from 'vitest'

import { observeWebRtcRoute } from './route.js'

function peer(local: unknown = 'host', remote: unknown = 'srflx') {
  const records: Record<string, unknown>[] = [
    { id: 'transport', type: 'transport', selectedCandidatePairId: 'pair' },
    { id: 'pair', type: 'candidate-pair', state: 'succeeded', localCandidateId: 'local', remoteCandidateId: 'remote' },
    { id: 'local', type: 'local-candidate', candidateType: local },
    { id: 'remote', type: 'remote-candidate', candidateType: remote },
  ]
  return { records, connectionState: 'connected', async getStats() { return records } }
}

describe('observed WebRTC routes', () => {
  it('reports a relay on the selected pair, and unknown rather than direct when selection is unclear', async () => {
    await expect(observeWebRtcRoute(peer('relay', 'host'))).resolves.toMatchObject({ route: 'relay' })
    const unused = peer()
    unused.records.push({ id: 'unused', type: 'local-candidate', candidateType: 'relay' })
    await expect(observeWebRtcRoute(unused)).resolves.toEqual({ route: 'direct', localCandidateType: 'host', remoteCandidateType: 'srflx' })
    const nominated = peer(); nominated.records.shift(); nominated.records[0]!.nominated = true
    await expect(observeWebRtcRoute(nominated)).resolves.toMatchObject({ route: 'unknown' })
  })
})
