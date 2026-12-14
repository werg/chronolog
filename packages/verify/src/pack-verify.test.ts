import { describe, expect, it } from 'vitest'
import { packReducers } from '@chronolog/pack'

const SHOPPING_V1 = `
export default {
  reduce(state, tx) {
    const cur = state && typeof state === 'object' && !Array.isArray(state) ? { ...state } : { items: [] };
    const p = tx.payload;
    if (!p || typeof p !== 'object' || Array.isArray(p)) return { ok: false, code: 'bad_payload' };
    if (p.action === 'add' && typeof p.item === 'string' && p.item.length > 0) {
      return { ok: true, state: { items: cur.items.concat([p.item]).slice(-50) } };
    }
    return { ok: false, code: 'unknown_action' };
  },
  query(state) { return state || { items: [] }; }
};
`

const CRASHING_AGENT_REDUCER = `
export default {
  reduce(state, tx) {
    return { ok: true, state: tx.payload.deeply.nested.crash };
  }
};
`


describe('Tier 0 Pack DX', () => {
  it('Tier 0 packReducers({ verify: true }) emits unsigned quickjs-inline derivations and rejects crashing agent reducers', async () => {
    const packed = await packReducers({
      entries: {
        'app/shopping': { source: SHOPPING_V1, name: 'shopping', version: '1.0.0' },
      },
      verify: { seeds: [1, 2], runsPerSeed: 6, maxSteps: 5 },
    })
    const entry = packed.entries['app/shopping']!
    expect(entry.verifyDrvRef).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
    expect(entry.verifyResultRef).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
    expect(entry.verifyResult?.verdict).toBe('passed-bounded')
    expect(packed.lockfile.packages['app/shopping']?.verifyDrvRef).toBe(entry.verifyDrvRef)

    await expect(packReducers({
      entries: {
        'app/broken': { source: CRASHING_AGENT_REDUCER, name: 'broken', version: '1.0.0' },
      },
      verify: { seeds: [1], runsPerSeed: 4, maxSteps: 3 },
    })).rejects.toThrow(/PACK_VERIFY_REFUTED:app\/broken/u)
  })
})
