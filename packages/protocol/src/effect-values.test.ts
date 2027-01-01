import { expect, it } from 'vitest'
import { normalizeEffectProgram } from './effect-values.js'

const program = { format: 'chronolog-effect-program/v1', source: { topic: 'outbox', query: 'one' }, word: 'mail.send', destinations: ['mail'] }

it('the config of an effect program names the word, and guests only by saying so', () => {
  expect(normalizeEffectProgram(program)).toEqual(program)
  expect(normalizeEffectProgram({ ...program, guests: true })).toEqual({ ...program, guests: true })
  for (const wrong of [{ guests: false }, { guests: 'yes' }, { word: '' }, { capability: 'administrator' }]) expect(() => normalizeEffectProgram({ ...program, ...wrong })).toThrow('EFFECT_VALUE_INVALID')
  const { word: _, ...wordless } = program
  expect(() => normalizeEffectProgram(wordless)).toThrow('EFFECT_VALUE_INVALID')
})
