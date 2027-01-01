import { describe, expect, it } from 'vitest'
import { ProgramRejectedError, lacking } from './domain-fold.js'
import { askReason, lacksIn } from './log-rules.js'

describe('a refusal for want of a right', () => {
  it('says the word and the place, and they can be read back from the reason alone', () => {
    for (const lacks of [{ word: 'bind', at: 'topic:crm/customers' }, { word: 'do:post', at: 'topic:a@b' }, { word: 'govern', at: 'page' }]) {
      expect(lacksIn(askReason(lacks))).toEqual(lacks)
    }
    expect(lacksIn('TOPIC_UNBOUND_AT_TIME:crm')).toBeNull()
    expect(lacksIn('AUTHORITY_ASK:bind')).toBeNull()
  })
  it('carries what is missing beside the reason', () => {
    const error = lacking({ word: 'bind', at: 'topic:crm', by: 'crm' })
    expect(error).toBeInstanceOf(ProgramRejectedError)
    expect(error).toMatchObject({ code: 'AUTHORITY_ASK:bind@topic:crm', lacks: { word: 'bind', at: 'topic:crm', by: 'crm' } })
  })
})
