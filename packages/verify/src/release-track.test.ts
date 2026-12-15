import { expect, it } from 'vitest'
import { defaultTrackRule, evaluateTrackedEntryActivation } from '@chronolog/peer-session'

it('requires compatible inputs before authenticated time can enable a tracked release', () => {
  const rule = defaultTrackRule({ sourceLogId: '1'.repeat(64), delayMs: 20 })
  for (const isDetached of [false, true]) for (const isSealed of [false, true]) {
    for (const schema of [undefined, '1', '2']) for (const interpreter of [undefined, 'vm1', 'vm2']) {
      for (const time of [0, 119, 120, 121]) {
        const decision = evaluateTrackedEntryActivation({
          rule, currentSeq: 0, isDetached, isSealed, authorityFinalThroughMs: time,
          ...(schema ? { currentSchemaVersion: schema } : {}),
          ...(interpreter ? { currentInterpreterRef: interpreter } : {}),
          entry: { seq: 1, version: '1.0.0', security: 'normal', publishedAtMs: 100, revoked: false,
            stateSchemaVersion: '1', requiredInterpreter: 'vm1' },
        })
        const eligible = !isDetached && !isSealed && schema === '1' && interpreter === 'vm1'
        expect(decision.action).toBe(eligible ? time >= 120 ? 'activate' : 'soaking' : 'hold')
      }
    }
  }
})
