import { expect, it } from 'vitest'
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'
import { utf8, JSON_VALUE_LIMITS } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { checkedApplicationInputSchema, parseApplicationInput } from '../../authority/src/definition.js'
import { validateInput, type ApplicationInputSchema } from '../../authority/src/input-schema.js'
import { APPLICATION_INPUT_SCHEMA_SOURCE } from './input-schema.generated.js'
import { STD_SCHEMA_SOURCE } from './std-stdlib-extra.js'
import { QuickJsSandbox } from './quickjs-sandbox.js'

const vectors: readonly { readonly schema: JsonValue; readonly value: JsonValue }[] = [
  { schema: { type: 'array', items: { type: 'string' } }, value: Array.from({ length: 400 }, () => 'x'.repeat(1000)) },
  { schema: { type: 'string', maxLength: 400_000 }, value: 'x'.repeat(400_000) },
  { schema: { type: 'array', items: { type: 'integer' } }, value: Array.from({ length: 10_000 }, (_, index) => index) },
  { schema: true, value: { arbitrary: [null, 1.25, true, { nested: 'value' }] } },
  { schema: { type: 'object', properties: {} }, value: { undeclared: 1 } },
  { schema: { type: 'object', properties: {}, additionalProperties: true }, value: { declared: { nested: [1, 2] } } },
  { schema: { type: 'object', properties: {}, additionalProperties: { type: 'integer', minimum: 0 } }, value: { a: 2, b: 3 } },
  { schema: { type: 'object', properties: {}, additionalProperties: { type: 'integer', minimum: 0 } }, value: { a: -1 } },
  { schema: { type: 'string', minLength: 1, maxLength: 1 }, value: '🌱' },
  { schema: { type: 'string', maxLength: 1 }, value: '🌱🌱' },
  { schema: { type: 'string', pattern: '^cas:sha256-[0-9a-f]{64}$' }, value: 'cas:sha256-' + 'a'.repeat(64) },
  { schema: { type: 'string', pattern: '^[0-9a-f]{64}$' }, value: 'x'.repeat(64) },
  { schema: { type: 'array', items: true, maxItems: 2 }, value: [{ a: 1 }, ['two']] },
  { schema: { type: 'integer' }, value: 9_007_199_254_740_992 },
  { schema: { anyOf: [{ type: 'null' }, { type: 'number', minimum: 0.25, maximum: 1.75 }] }, value: 1.5 },
  { schema: { anyOf: [{ type: 'null' }, { type: 'number', minimum: 0.25, maximum: 1.75 }] }, value: 2 },
  { schema: {}, value: 'cannot bypass validation' },
  { schema: { type: 'object', properties: {}, additionalProperties: null }, value: {} },
  { schema: { type: 'array' }, value: [] },
  { schema: { type: 'string', unexpected: true }, value: 'unknown schema keyword' },
  { schema: { type: 'string', pattern: '^(a+)+$' }, value: 'unsafe pattern' },
  { schema: { type: 'object', properties: {}, required: ['missing'] }, value: {} },
]

it('pins the exact ordinary authority validator source without reflection', async () => {
  const source = new URL('../../authority/src/input-schema.ts', import.meta.url)
  const result = await build({ absWorkingDir: fileURLToPath(new URL('../../../', import.meta.url)), entryPoints: [fileURLToPath(source)], bundle: true, write: false, format: 'esm', platform: 'neutral', target: 'es2022', legalComments: 'none' })
  expect(APPLICATION_INPUT_SCHEMA_SOURCE).toBe(result.outputFiles[0]!.text)
})

it('accepts and rejects the same bounded schema language in tools and actual pinned QuickJS execution', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const schema = await cas.put(utf8(STD_SCHEMA_SOURCE), [], 'public')
  const program = await cas.put(utf8("import { validate } from 'chronolog/schema'; export default { query(_state, input) { return input.map(item => validate(item.schema, item.value)); } };"), [], 'public')
  const sandbox = new QuickJsSandbox()
  try {
    const result = await sandbox.invoke({
      imports: { 'app/schema-test': `cas:sha256-${program}`, 'chronolog/schema': `cas:sha256-${schema}` }, builtins: {}, moduleSpecifier: 'app/schema-test', exportName: 'default',
      method: 'query', state: null, payload: vectors, tx: { opId: '0'.repeat(64), author: '1'.repeat(3904), authorTimestampMs: 1, operationId: 'validate' }, topics: {}, cas, casPartition: 'public', readOnly: true,
      executionState: null, publicOnly: false, maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 50_000_000, logId: 'ab'.repeat(32),
    })
    expect(result).toEqual({ ok: true, value: vectors.map(item => validateInput(item.schema, item.value)) })
    for (const item of vectors) {
      const validation = validateInput(item.schema, item.value)
      if (validation.ok) expect(parseApplicationInput(item.schema as ApplicationInputSchema, item.value)).toEqual(item.value)
      else expect(() => parseApplicationInput(item.schema as ApplicationInputSchema, item.value)).toThrow()
    }
  } finally { sandbox.dispose() }
})

it('normalizes closed defaults without mutating input schemas and rejects non-JSON and excessive work', () => {
  const source = { type: 'object' as const, properties: { label: { type: 'string' as const, enum: ['a'] } }, required: ['label'] }
  const schema = checkedApplicationInputSchema(source)
  expect(schema).toMatchObject({ additionalProperties: false })
  expect(Object.isFrozen(source.required)).toBe(false)
  for (const value of [undefined, Number.NaN, 1n, new Date(0), Array(2), { get value() { throw Error('accessor must not execute') } }]) expect(validateInput(true, value).ok).toBe(false)
  expect(validateInput(true, 'x'.repeat(65_536)).ok).toBe(true)
  expect(validateInput(true, 'x'.repeat(JSON_VALUE_LIMITS.maxBytes)).ok).toBe(false)
  expect(validateInput({ type: 'string' }, 'x'.repeat(400_000)).ok).toBe(true)
  expect(() => checkedApplicationInputSchema({ type: 'string', description: 'x'.repeat(65_536) })).toThrow()
  expect(validateInput(true, Array(JSON_VALUE_LIMITS.maxNodes).fill(null)).ok).toBe(false)
  let deep: unknown = true
  for (let index = 0; index < 17; index++) deep = { type: 'array', items: deep }
  expect(() => checkedApplicationInputSchema(deep as ApplicationInputSchema)).toThrow('APPLICATION_SCHEMA_INVALID')
})

it('applies the same full input byte boundary inside pinned execution', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const schema = await cas.put(utf8(STD_SCHEMA_SOURCE), [], 'public')
  const program = await cas.put(utf8(`import { validate } from 'chronolog/schema';
    export default { query() { const n = ${JSON_VALUE_LIMITS.maxBytes};
      return [validate(true, 'x'.repeat(n - 2)).ok, validate(true, 'x'.repeat(n - 1)).ok]; } };`), [], 'public')
  const sandbox = new QuickJsSandbox()
  try {
    const result = await sandbox.invoke({
      imports: { 'app/schema-boundary': `cas:sha256-${program}`, 'chronolog/schema': `cas:sha256-${schema}` }, builtins: {}, moduleSpecifier: 'app/schema-boundary', exportName: 'default',
      method: 'query', state: null, payload: null, tx: { opId: '0'.repeat(64), author: '1'.repeat(3904), authorTimestampMs: 1, operationId: 'boundary' }, topics: {}, cas, casPartition: 'public', readOnly: true,
      executionState: null, publicOnly: false, maxMemoryBytes: 128 * 1024 * 1024, maxFuel: 1_000_000_000, logId: 'ab'.repeat(32),
    })
    expect(result).toEqual({ ok: true, value: [true, false] })
    expect(parseApplicationInput(true, 'x'.repeat(JSON_VALUE_LIMITS.maxBytes - 2))).toHaveLength(JSON_VALUE_LIMITS.maxBytes - 2)
    expect(validateInput(true, '\n'.repeat(JSON_VALUE_LIMITS.maxBytes / 2 - 1)).ok).toBe(true)
    expect(validateInput(true, '\n'.repeat(JSON_VALUE_LIMITS.maxBytes / 2)).ok).toBe(false)
  } finally { sandbox.dispose() }
}, 60_000)
