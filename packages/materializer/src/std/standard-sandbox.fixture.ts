import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { CAS_BUILTIN_ID, CRYPTO_BUILTIN_ID, QuickJsSandbox, type ReducerInvocationInput } from '../quickjs-sandbox.js'
import type { ReducerOutcome } from '../reducer-types.js'
import { seedStandardModules } from '../std-modules.js'
import { mayAll } from '../who-may.fixture.js'

/**
 * Invoke individual standard programs, carrying forward only successful reductions. `grants`: which words each
 * principal has, at every place.
 */
export async function standardSandbox(initial: Record<string, JsonValue>, grants: Readonly<Record<string, readonly string[]>> = {}) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas)
  const sandbox = new QuickJsSandbox()
  const logId = 'ab'.repeat(32), whoMay = mayAll(grants)
  const topicBindings = {
    $publications: { module: 'chronolog/publications', export: 'signedReleases' },
  }
  type Topic = keyof typeof topicBindings
  let topics = initial
  let seq = 0
  const invoke = async (topic: Topic, method: 'reduce' | 'query', payload: JsonValue, tx?: ReducerInvocationInput['tx']) => {
    const binding = topicBindings[topic]
    const result = await sandbox.invoke({
      imports, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID },
      topicBindings, moduleSpecifier: binding.module, exportName: binding.export, method, logId,
      state: topics[topic] ?? null, payload, topics, topic, whoMay, ...(tx === undefined ? {} : { tx }),
      cas, casPartition: 'public', readOnly: method !== 'reduce',
      maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 500_000,
    })
    if (!result.ok) throw new Error(`${result.code}: ${result.detail ?? ''}`)
    return result.value
  }
  return {
    logId,
    dispose: () => sandbox.dispose(),
    topic: (topic: Topic) => topics[topic],
    query: (topic: Topic, payload: JsonValue) => invoke(topic, 'query', payload),
    async reduce(topic: Topic, author: string, input: JsonValue, time?: number) {
      seq++
      const result = await invoke(topic, 'reduce', input, {
        logId, author, authorTimestampMs: time ?? 10 * seq, operationId: `op-${seq}`, opId: seq.toString(16).padStart(64, '0'),
        updates: [{ topic, input }], updateIndex: 0, visibility: 'public',
      }) as ReducerOutcome
      if (result.ok && result.keep !== true) topics = { ...topics, [topic]: result.state }
      return result
    },
  }
}
