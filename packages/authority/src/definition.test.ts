import { expect, it } from 'vitest'
import { canonicalJson, JSON_VALUE_LIMITS, type EventPayload } from '@chronolog/protocol'
import { recordDigest } from './codec.js'
import { applicationDescriptionDigest, parseApplicationInput, validateApplicationDescription, type ApplicationDescription } from './definition.js'

const description: ApplicationDescription = {
  id: 'fractional-input', version: '1',
  commands: [{ name: 'adjust', description: 'Bounded fractional input', input: { type: 'number', minimum: 0.25, maximum: 1.75 } }],
  queries: [],
}
it('digests validated fractional bounds using domain-separated canonical description JSON', async () => {
  const validated = validateApplicationDescription(description), schema = validated.commands[0]!.input
  expect(parseApplicationInput(schema, 0.25)).toBe(0.25); expect(parseApplicationInput(schema, 1.75)).toBe(1.75)
  expect(() => parseApplicationInput(schema, 0.24)).toThrow('APPLICATION_INPUT_INVALID')
  expect(() => parseApplicationInput(schema, 1.76)).toThrow('APPLICATION_INPUT_INVALID')
  const digest = await applicationDescriptionDigest(description)
  expect(digest).toMatch(/^[0-9a-f]{64}$/u)
  expect(digest).toBe(await recordDigest(['application-description/v1', canonicalJson(validated as unknown as EventPayload, { maxBytes: 262_144, maxNodes: 65_536, maxDepth: 32 })]))
  const reordered: ApplicationDescription = { queries: [], commands: [{ input: { maximum: 1.75, minimum: 0.25, type: 'number' }, description: 'Bounded fractional input', name: 'adjust' }], version: '1', id: 'fractional-input' }
  expect(await applicationDescriptionDigest(reordered)).toBe(digest)
  await expect(recordDigest({ minimum: 0.25 })).rejects.toThrow()
})
it('still rejects reversed or nonfinite bounds before hashing public descriptions', async () => {
  const changed = (minimum: number, maximum: number): ApplicationDescription => ({ ...description, commands: [{ ...description.commands[0]!, input: { type: 'number', minimum, maximum } }] })
  await expect(applicationDescriptionDigest(changed(1.75, 0.25))).rejects.toThrow('APPLICATION_SCHEMA_INVALID')
  await expect(applicationDescriptionDigest(changed(Number.NaN, 1.75))).rejects.toThrow()
  await expect(applicationDescriptionDigest(changed(0.25, Number.POSITIVE_INFINITY))).rejects.toThrow()
})
it('validates post-quantum arguments against their declared bounds independently of small event and schema metadata limits', async () => {
  const pqSchema = {
    type: 'object' as const,
    properties: {
      recipients: { type: 'array' as const, items: { type: 'string' as const, minLength: 3904, maxLength: 3904 }, maxItems: 16 },
      sealedBox: { type: 'string' as const, maxLength: 65_536 },
    },
    required: ['recipients', 'sealedBox'],
    additionalProperties: false as const,
  }
  const validated = validateApplicationDescription({
    id: 'pq-envelope', version: '1',
    commands: [{ name: 'putHandoff', description: 'Post-quantum handoff', input: pqSchema }],
    queries: [],
  })
  const input = { recipients: ['a'.repeat(3904), 'b'.repeat(3904), 'c'.repeat(3904)], sealedBox: 'x'.repeat(24_000) }
  expect(parseApplicationInput(validated.commands[0]!.input, input)).toEqual(input)
  const larger = { ...input, sealedBox: 'x'.repeat(60_000) }
  expect(parseApplicationInput(validated.commands[0]!.input, larger)).toEqual(larger)
  expect(() => parseApplicationInput(validated.commands[0]!.input, { ...input, sealedBox: 'x'.repeat(65_537) })).toThrow('APPLICATION_INPUT_INVALID')
  await expect(applicationDescriptionDigest({
    id: 'pq-envelope', version: '1',
    commands: [{ name: 'putHandoff', description: 'Too large schema bound', input: { type: 'string', maxLength: JSON_VALUE_LIMITS.maxBytes + 1 } }],
    queries: [],
  })).rejects.toThrow('APPLICATION_SCHEMA_INVALID')
})
