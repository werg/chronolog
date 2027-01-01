/** A drive as a log keeps one, for jobs that have it mounted: the standard drive reducer applies what their steps write. */
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import type { ContentAddressedStore } from '@chronolog/records'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { seedStandardModules } from './std-modules.js'
import { seedDrive } from './wasi-process-proof-fixture.js'
import { mayAll } from './who-may.fixture.js'

/** A drive as a log keeps one: `wrote` applies a step's commands to it. */
export async function driveOf(cas: ContentAddressedStore, files: Readonly<Record<string, string>>) {
  const imports = await seedStandardModules(cas), sandbox = new QuickJsSandbox(), logId = 'ab'.repeat(32)
  let state: JsonValue = { format: 'chronolog-vfs/v2', treeRoot: await seedDrive(cas, { files }), nextIno: 100 }, seq = 0
  const invoke = async (method: 'reduce' | 'query', payload: JsonValue) => {
    seq++
    const answer = await sandbox.invoke({
      imports, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier: 'chronolog/vfs', exportName: 'default', method, logId, state, payload, topic: 'vfs', topics: { vfs: state }, whoMay: mayAll({ job: ['read', 'write'] }),
      ...(method === 'query' ? {} : { tx: { logId, author: 'job', authorTimestampMs: seq, operationId: `op-${seq}`, opId: seq.toString(16).padStart(64, '0'), updates: [{ topic: 'vfs', input: payload }], updateIndex: 0, visibility: 'public' as const } }),
      cas, casPartition: 'public', readOnly: method === 'query', maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 5_000_000,
    })
    if (!answer.ok) throw new Error(`${answer.code}: ${answer.detail ?? ''}`)
    return answer.value as { ok?: boolean; state?: JsonValue; keep?: boolean }
  }
  return {
    context: (): JsonValue => ({ drive: state }),
    root: (): string => (state as { treeRoot: string }).treeRoot,
    async wrote(commands: readonly JsonValue[]): Promise<void> {
      for (const command of commands) {
        const answer = await invoke('reduce', command)
        if (answer.ok !== true) throw new Error(`the drive refused ${JSON.stringify(command)}`)
        if (answer.keep !== true) state = answer.state!
      }
    },
  }
}
/** What the drive of `tests/mounted.wat` has when the job begins. */
export const MOUNTED_FILES: Readonly<Record<string, string>> = { '/in': 'from the drive\n', '/log': 'first\n', '/old': 'renamed\n' }

/** The time and id of the step `n` of a recorded job. The clock goes back now and then, as a device's may. */
export const stepAt = (n: number): { readonly timeMs: number; readonly elapsedMs: number; readonly intentId: string } =>
  ({ timeMs: 1_700_000_000_000 + (n * 7 % 11) * 1000, elapsedMs: n * 1000, intentId: (n + 1).toString(16).padStart(64, '0') })
