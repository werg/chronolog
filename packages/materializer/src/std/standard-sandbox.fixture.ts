import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { CAS_BUILTIN_ID, CRYPTO_BUILTIN_ID, QuickJsSandbox, type ReducerInvocationInput } from '../quickjs-sandbox.js'
import type { ReducerOutcome } from '../reducer-types.js'
import { seedStandardModules } from '../std-modules.js'

/** Invoke individual standard programs, carrying forward only successful reductions. */
export async function standardSandbox(initial: Record<string, JsonValue>, admission = 'attestedAdmission') {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas)
  const sandbox = new QuickJsSandbox()
  const logId = 'ab'.repeat(32)
  const topicBindings = {
    $admission: { module: 'chronolog/admission', export: admission },
    $keys: { module: 'chronolog/groups', export: 'keyGroups' },
    $publications: { module: 'chronolog/publications', export: 'signedReleases' },
    $reducers: initial.$builders === undefined
      ? { module: 'chronolog/admission', export: 'adminOnlyReducers' }
      : { module: 'chronolog/builders', export: 'attestedReducers' },
  }
  type Topic = keyof typeof topicBindings
  let topics = initial
  let seq = 0
  const invoke = async (topic: Topic, method: 'reduce' | 'query' | 'authorize', payload: JsonValue, tx?: ReducerInvocationInput['tx']) => {
    const binding = topicBindings[topic]
    const result = await sandbox.invoke({
      imports, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID },
      topicBindings, moduleSpecifier: binding.module, exportName: binding.export, method, logId,
      state: topics[topic] ?? null, payload, topics, ...(tx === undefined ? {} : { tx }),
      cas, casPartition: 'public', readOnly: method !== 'reduce', publicOnly: true, executionState: null,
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
    authorize: (tx: NonNullable<ReducerInvocationInput['tx']>) => invoke('$admission', 'authorize', null, tx),
    async reduce(topic: Topic, author: string, input: JsonValue, time?: number) {
      seq++
      const result = await invoke(topic, 'reduce', input, {
        logId, author, authorTimestampMs: time ?? 10 * seq, operationId: `op-${seq}`, opId: seq.toString(16).padStart(64, '0'),
        updates: [{ topic, input }], updateIndex: 0, visibility: 'public',
      }) as ReducerOutcome
      if (result.ok) topics = { ...topics, [topic]: result.state }
      return result
    },
  }
}
