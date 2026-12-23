import { createHash } from 'node:crypto'
import { canonicalJson, DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it, type TestContext } from 'vitest'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { seedStandardModules } from './std-modules.js'

// What `chronolog/proc-tree` keeps of a step whose output is only the end of what it wrote
// (docs/WASI_PROCESSES.md): the whole lengths, the blob of the bytes, and what a child passes on.

const ROOT = (n: number) => casRef(n.toString(16).padStart(64, '0'))
const LOG = 'a'.repeat(64), OWNER = 'b'.repeat(64)
type Row = Record<string, JsonValue>

async function harness(context: TestContext) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas)
  const sandbox = new QuickJsSandbox()
  context.onTestFinished(() => sandbox.dispose())
  let state: JsonValue = null, time = 0, asked = 0
  const answers: Row[] = []
  const run = async (command: string, args: Row, ...outputs: Row[]) => {
    time++
    answers.push(...outputs)
    const opId = time.toString(16).padStart(64, '0')
    const out = await sandbox.invoke({
      imports, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier: 'chronolog/proc-tree', exportName: 'default',
      method: 'reduce', state, logId: LOG, publicOnly: false, executionState: null, topics: {}, cas, casPartition: 'public',
      config: { derive: { descriptors: [ROOT(500)] } },
      tx: { logId: LOG, author: OWNER, authorTimestampMs: time, opId, operationId: opId }, authorityGrants: { [OWNER]: ['writer'] },
      payload: { command, arguments: args }, maxFuel: 1_000_000, maxMemoryBytes: 16 * 1024 * 1024, readOnly: false,
      derive: {
        answer() {
          asked++
          return { output: { status: 'suspended', checkpointRoot: ROOT(1000 + asked), memoryRoot: ROOT(2000 + asked), commands: [],
            cumulativeFuelUsed: String(asked), quantumFuelUsed: 1, frame: null, waitReason: 'quantum', ...answers.shift() } }
        },
        resolve: () => Promise.reject(new Error('unexpected pending derivation')),
      },
    })
    if (!out.ok) throw new Error(out.detail ?? out.code)
    const result = out.value as { ok: boolean; code?: string; state: JsonValue }
    if (!result.ok) throw new Error(result.code)
    state = result.state
  }
  const proc = (pid: string) => (state as unknown as { procs: Record<string, Row> }).procs[pid]!
  return { run, proc, digest: () => createHash('sha256').update(canonicalJson(state, { maxDepth: 64, maxBytes: 1 << 24, maxNodes: 1 << 20 })).digest('hex') }
}
const FIELDS = ['stdoutBytes', 'stderrBytes', 'stdoutDeltaBytes', 'stdoutDeltaRef'] as const
const lengths = (row: Row) => Object.fromEntries(FIELDS.filter(field => Object.hasOwn(row, field)).map(field => [field, row[field]]))

it('a process shows the lengths and the blob of a step that was cut, and none of them otherwise', async context => {
  const { run, proc } = await harness(context)
  await run('spawn', { pid: 'p' }, { stdout: 'ready', stdoutDelta: 'ready', stderr: '' })
  expect(lengths(proc('p'))).toEqual({})
  await run('step', { pid: 'p' }, { stdout: 'tail', stdoutBytes: 100_005, stdoutDelta: 'tail', stdoutDeltaBytes: 100_000, stdoutDeltaRef: ROOT(7), stderr: 'e', stderrBytes: 70_000 })
  expect(proc('p')).toMatchObject({ stdout: 'tail', stdoutDelta: 'tail', stderr: 'e' })
  expect(lengths(proc('p'))).toEqual({ stdoutBytes: 100_005, stdoutDeltaBytes: 100_000, stdoutDeltaRef: ROOT(7), stderrBytes: 70_000 })
  // A write that runs nothing leaves them; a fork of the step before the cut has none of its stdout.
  await run('fork', { pid: 'p', childPid: 'same' })
  expect(lengths(proc('same'))).toEqual(lengths(proc('p')))
  await run('fork', { pid: 'p', childPid: 'past', fromStep: 1 })
  expect(proc('past')).toMatchObject({ stdout: 'ready', stdoutDelta: '' })
  expect(lengths(proc('past'))).toEqual({ stderrBytes: 70_000 })
  // A step given up changes neither stream; the next one that fits has no lengths.
  await run('step', { pid: 'p' }, { rewound: true, waitReason: 'pipe', checkpointRoot: proc('p').checkpointRoot!, stdout: '', stdoutDelta: '', stderr: '' })
  expect(proc('p')).toMatchObject({ stdout: 'tail', stdoutDelta: '', stderr: 'e' })
  expect(lengths(proc('p'))).toEqual({ stdoutBytes: 100_005, stderrBytes: 70_000 })
  await run('deliver', { pid: 'p', kind: 'message', data: 'x', step: true }, { stdout: 'all', stdoutDelta: 'l', stderr: '' })
  expect(proc('p')).toMatchObject({ stdout: 'all', stdoutDelta: 'l' })
  expect(lengths(proc('p'))).toEqual({})
})

const child = { spawned: [{ pid: 2, command: 'x', argv: ['x'], cwd: '/', env: {}, descriptorRef: ROOT(500) }], waitReason: 'child', waitPid: 2 }

it('a child whose output was cut passes on its end, its blob, and what it added to stderr', async context => {
  const { run, proc } = await harness(context)
  await run('spawn', { pid: 'p', wasi: true, argv: ['p'] }, { ...child, stdout: '> ', stdoutDelta: '> ' },
    { stdout: 'end', stdoutBytes: 90_000, stdoutDelta: 'end', stdoutDeltaBytes: 90_000, stdoutDeltaRef: ROOT(9), stderr: 'aé', stderrBytes: 50_000 })
  expect(proc('p')).toMatchObject({ stdoutDelta: '> end', stdoutDeltaBytes: 90_002, stdoutDeltaRef: ROOT(9) })
  expect(proc('p').inbox).toEqual([{ kind: 'output', fd: 1, data: 'end' }, { kind: 'output', fd: 2, data: 'aé' }])
  // Five bytes more, the same letters as before them: they are new all the same.
  await run('step', { pid: 'p.2' }, { stdout: 'end', stdoutBytes: 90_000, stdoutDelta: '', stderr: 'éaaaé', stderrBytes: 50_005 })
  expect((proc('p').inbox as Row[])[1]).toEqual({ kind: 'output', fd: 2, data: 'aéaaaé' })
  await run('step', { pid: 'p.2' }, { stdout: 'end', stdoutBytes: 90_000, stdoutDelta: '', stderr: 'éaaaé', stderrBytes: 50_005 })
  expect((proc('p').inbox as Row[])[1]).toEqual({ kind: 'output', fd: 2, data: 'aéaaaé' })
})

it('of steps whose output was not cut it keeps what it kept before', async context => {
  const { run, digest } = await harness(context)
  let out = '', err = ''
  await run('spawn', { pid: 'p', wasi: true, argv: ['p'] }, { ...child, stdout: '> ', stdoutDelta: '> ', stderr: 'é' }, { stdout: 'a', stdoutDelta: 'a', stderr: 'b' })
  for (let i = 0; i < 6; i++) {
    const text = `${i} \u{1f600}é\n`.repeat(i === 5 ? 1_000 : i)
    out += text
    err += text
    await run('step', { pid: 'p.2' }, { stdout: out, stdoutDelta: text, stderr: i === 3 ? 'other' : err })
  }
  await run('fork', { pid: 'p.2', childPid: 'past', fromStep: 3 })
  await run('fork', { pid: 'p.2', childPid: 'same' })
  await run('step', { pid: 'p.2' }, { rewound: true, waitReason: 'pipe', checkpointRoot: ROOT(1008), stdout: '', stdoutDelta: '', stderr: '' })
  await run('deliver', { pid: 'p.2', kind: 'message', data: 'x', step: true }, { status: 'exited', exitCode: 0, stdout: out + '!', stdoutDelta: '!', stderr: err + '!' }, { stdout: '> done', stdoutDelta: 'done' })
  await run('signal', { pid: 'past', signal: 'SIGKILL' })
  // The digest of the state the program of Chronolog 0.3.5 makes of the same commands.
  expect(digest()).toBe('b6927598f289e432f8170a27c3b735fe0033a3474655030dc92931580e974374')
})
