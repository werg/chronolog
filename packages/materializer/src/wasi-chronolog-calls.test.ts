import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, computeCasHash, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { clearWarmContinuationInstances, putWasmContinuationProgram, type WasiProcV3QuantumOutput } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { wat } from './wasi-proc-v3-test-fixture.js'

// The calls of `chronolog_proc` that ask the log, read and make stored content and stage writes: in a resident process as in a one-shot run.

const LIMITS = { maxMemoryBytes: 1 << 20, maxFuel: 1_000_000_000 }
/** `body` in a program that prints numbers and text, and can count for a while. 'text' stands for its address and length. */
function program(body: string): Uint8Array {
  const data: string[] = []
  let at = 8192
  const text = (code: string): string => code.replace(/'([^']*)'/gu, (_, chars: string) => {
    data.push(`(data (i32.const ${at}) "${[...chars].map(c => `\\${c.charCodeAt(0).toString(16).padStart(2, '0')}`).join('')}")`)
    at += chars.length
    return `(i32.const ${at - chars.length}) (i32.const ${chars.length})`
  })
  return wat(`(module
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "chronolog_proc" "log_query" (func $query (param i32 i32 i32 i32 i32 i32) (result i32)))
    (import "chronolog_proc" "read_last_out" (func $last (param i32 i32) (result i32)))
    (import "chronolog_proc" "cas_get" (func $get (param i32 i32 i32 i32) (result i32)))
    (import "chronolog_proc" "cas_put" (func $make (param i32 i32 i32 i32 i32) (result i32)))
    (import "chronolog_proc" "topic_write" (func $stage (param i32 i32 i32 i32) (result i32)))
    (import "chronolog_proc" "deflate_raw" (func $deflate (param i32 i32 i32 i32) (result i32)))
    (import "chronolog_proc" "inflate_raw" (func $inflate (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 2)
    (func $say (param $at i32) (param $n i32)
      (i32.store (i32.const 0) (local.get $at)) (i32.store (i32.const 4) (local.get $n))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
    (func $num (param $n i32)
      (if (i32.lt_s (local.get $n) (i32.const 0)) (then (i32.store8 (i32.const 16) (i32.const 45)) (call $say (i32.const 16) (i32.const 1)) (local.set $n (i32.sub (i32.const 0) (local.get $n)))))
      (i32.store8 (i32.const 16) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10)))) (i32.store8 (i32.const 17) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
      (i32.store8 (i32.const 18) (i32.const 32)) (call $say (i32.const 16) (i32.const 3)))
    ;; Long enough for a step of 1,000 to end in it
    (func $wait (local $i i32) (loop $l (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 2000)))))
    ${text(`(func (export "_start") (local $n i32) ${body})`)} ${data.join('\n')})`)
}

/** What the program prints and stages in a one-shot run, which it does too in a resident process: in one step, in many, and on devices that have only the checkpoints. */
async function same(bytes: Uint8Array, { topics = {}, writes = [], seed }: {
  topics?: Record<string, JsonValue>; writes?: string[]; seed?: (cas: ContentAddressedStore) => Promise<void>
} = {}) {
  const store = async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await seed?.(cas)
    return cas
  }
  const run = async (cas: ContentAddressedStore, program: string, inputs: Record<string, JsonValue>) => (await executeWasiProcV3({
    cas, partition: 'public', context: {}, inputs, queryTopic: async topic => ({ value: topics[topic] ?? null }),
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, queriesLog: true, ...LIMITS },
  })).output
  const cas = await store()
  const once = await run(cas, casRef((await putBlobDag(cas, bytes, 'public')).hash), { writes }) as { exitCode?: number; stdout?: string; writes?: JsonValue }
  expect(once).toMatchObject({ exitCode: 0 })
  const compiled = await compileWasmContinuation(bytes, { allowWasi: true, residency: true, maxMemoryBytes: LIMITS.maxMemoryBytes, stackMemoryBytes: 64 * 1024 })
  for (const [quantumFuel, cold] of [[100_000_000, false], [1000, false], [1000, true]] as const) {
    let cas = await store()
    const program = await putWasmContinuationProgram(cas, compiled, 'public')
    const steps: WasiProcV3QuantumOutput[] = []
    do {
      if (cold && steps.length > 0) {
        // Another device, which has the program, the log's content and what the checkpoint links
        clearWarmContinuationInstances()
        const next = await store(), roots = [program, steps.at(-1)!.checkpointRoot!].map(parseCasRef)
        for (const hash of await cas.reachable(roots)) {
          const { bytes, links } = (await cas.get(hash))!
          await next.put(bytes, links, 'public')
        }
        cas = next
      }
      steps.push(await run(cas, program, { timeMs: 1000, quantum: { entry: '_start', argv: ['t'], quantumFuel, topicWrites: writes, ...(steps.length === 0 ? {} : { checkpointRoot: steps.at(-1)!.checkpointRoot! }) } }) as never)
    } while (steps.at(-1)!.waitReason === 'quantum' && steps.length < 1000)
    if (quantumFuel === 1000) expect(steps.length).toBeGreaterThan(3)
    expect(steps.at(-1)).toMatchObject({ status: 'exited', exitCode: 0, stdout: once.stdout })
    const staged = steps.flatMap(step => Object.entries(step.writes ?? {}).flatMap(([topic, list]) => list.map(write => [topic, write])))
    expect(staged).toEqual(Object.entries(once.writes ?? {}).flatMap(([topic, list]) => (list as JsonValue[]).map(write => [topic, write])))
  }
  return once
}

it('reads the content that an answer named, what that links and what it made itself, in any later step', async () => {
  const leaf = computeCasHash(utf8('the leaf')), root = computeCasHash(utf8('the root'), [leaf]), made = computeCasHash(utf8('made'), [leaf]), other = '7'.repeat(64)
  const read = (hash: string) => `(local.set $n (call $get '${hash}' (i32.const 1024) (i32.const 512))) (call $num (local.get $n)) (if (i32.gt_s (local.get $n) (i32.const 0)) (then (call $say (i32.const 1024) (local.get $n)))) (call $wait)`
  const { stdout } = await same(program(`
    ${read(root)} (drop (call $query 'files' (i32.const 0) (i32.const 0) (i32.const 1024) (i32.const 512))) (call $wait)
    ${read(leaf)} ${read(root)} ${read(leaf)}
    (call $num (call $make 'made' '["${leaf}"]' (i32.const 2048))) (call $say (i32.const 2048) (i32.const 64)) (call $wait)
    ${read(made)} ${read(other)} (call $num (call $make 'made' '["${other}"]' (i32.const 2048))) (call $num (call $get 'none' (i32.const 1024) (i32.const 512)))
  `), {
    topics: { files: { at: casRef(root) } },
    seed: async cas => { await cas.put(utf8('the leaf'), [], 'public'); await cas.put(utf8('the root'), [leaf], 'public') },
  })
  expect(stdout).toBe(`-03 -03 08 the root08 the leaf64 ${made}04 made-03 -03 -02 `)
})

it('has the rest of an answer that its buffer was too small for in a later step', async () => {
  const text = 'x'.repeat(90)
  const { stdout } = await same(program(`
    (local.set $n (call $query 'long' '{}' (i32.const 1024) (i32.const 10))) (call $num (i32.sub (local.get $n) (i32.const 40))) (call $wait)
    (local.set $n (call $last (i32.const 1024) (i32.const 512))) (call $say (i32.const 1024) (local.get $n))`), { topics: { long: text } })
  expect(stdout).toBe(`72 {"ok":true,"value":"${text}"}`)
})

it('stages what it may write, and says what it may not', async () => {
  const once = await same(program(`
    (call $num (call $stage 'notes' '{"command":"add","arguments":{"text":"one"}}')) (call $wait)
    (call $num (call $stage 'other' '{"command":"add","arguments":{}}')) (call $num (call $stage 'notes' '{"arguments":{}}'))
    (call $num (call $stage 'notes' '{"command":"add","arguments":{"text":"two"}}'))`), { writes: ['notes'] })
  expect(once).toMatchObject({ stdout: '00 -03 -02 00 ', writes: { notes: [{ command: 'add', arguments: { text: 'one' } }, { command: 'add', arguments: { text: 'two' } }] } })
})

it('compresses and decompresses', async () => {
  const { stdout } = await same(program(`
    (memory.fill (i32.const 1024) (i32.const 97) (i32.const 90)) (local.set $n (call $deflate (i32.const 1024) (i32.const 90) (i32.const 2048) (i32.const 512)))
    (call $num (local.get $n)) (call $wait) (call $num (call $inflate (i32.const 2048) (local.get $n) (i32.const 3072) (i32.const 512))) (call $say (i32.const 3072) (i32.const 90))
    (call $num (call $inflate 'nothing' (i32.const 3072) (i32.const 512)))`))
  expect(stdout).toMatch(/^0\d 90 a{90}-01 $/u)
})
