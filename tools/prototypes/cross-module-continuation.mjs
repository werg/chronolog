/**
 * Discriminating experiment: a kernel -> user -> kernel call chain, shared
 * kernel memory, and completed host operations survive Asyncify suspension.
 * This is a fixed-fixture experiment, not an accepted execution profile.
 * Run: node tools/prototypes/cross-module-continuation.mjs
 */
import assert from 'node:assert/strict'
import { Buffer } from 'node:buffer'
import { createHash } from 'node:crypto'
import process from 'node:process'
import binaryen from 'binaryen'

const { WebAssembly, structuredClone } = globalThis
const hash = bytes => createHash('sha256').update(bytes).digest('hex')
const stackPages = 1

const kernelWat = `(module
  (import "env" "memory" (memory $memory 1 4 shared))
  (import "user" "enter" (func $enter (param i32) (result i32)))
  (import "host" "poll" (func $poll (param i32)))
  (import "host" "entropy" (func $entropy (result i32)))
  (import "host" "emit" (func $emit (param i32)))
  (global $calls (mut i32) (i32.const 0))
  (func $inner (param $n i32) (result i32) (local $i i32) (local $sum i32)
    (local.set $i (i32.const 1))
    (block $done (loop $loop
      (br_if $done (i32.gt_u (local.get $i) (local.get $n)))
      (drop (i32.atomic.rmw.add (i32.const 0) (i32.const 1)))
      (local.set $sum (i32.add (local.get $sum) (call $entropy)))
      (i32.store (i32.add (i32.const 64) (i32.mul (local.get $i) (i32.const 4))) (local.get $sum))
      (call $emit (local.get $i))
      (call $poll (i32.const 1))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $loop)))
    (local.get $sum))
  (func $syscall (param $n i32) (result i32)
    (global.set $calls (i32.add (global.get $calls) (i32.const 1)))
    (i32.add (i32.const 13) (call $inner (local.get $n))))
  (func $boot (param $n i32) (result i32)
    (i32.add (i32.const 7) (call $enter (local.get $n))))
  (export "boot" (func $boot))
  (export "syscall" (func $syscall))
  (export "memory" (memory $memory))
  (export "calls" (global $calls)))`

const userWat = `(module
  (import "linux" "syscall" (func $syscall (param i32) (result i32)))
  (import "host" "poll" (func $poll (param i32)))
  (memory $memory 1 4)
  (global $calls (mut i32) (i32.const 0))
  (func $start (param $n i32) (result i32) (local $value i32)
    (global.set $calls (i32.add (global.get $calls) (i32.const 1)))
    (call $poll (i32.const 2))
    (local.set $value (i32.add (i32.const 11) (call $syscall (local.get $n))))
    (i32.store (i32.const 0) (local.get $value))
    (call $poll (i32.const 2))
    (local.get $value))
  (export "start" (func $start))
  (export "memory" (memory $memory))
  (export "calls" (global $calls)))`

function compile(wat, imports) {
  const module = binaryen.parseText(wat)
  const old = ['asyncify-imports', 'asyncify-in-secondary-memory', 'asyncify-secondary-memory-size']
    .map(key => /** @type {[string, string]} */ ([key, binaryen.getPassArgument(key)]))
  try {
    module.setFeatures(binaryen.Features.All)
    binaryen.setPassArgument('asyncify-imports', imports.join(','))
    binaryen.setPassArgument('asyncify-in-secondary-memory', '1')
    binaryen.setPassArgument('asyncify-secondary-memory-size', String(stackPages))
    module.runPasses(['asyncify'])
    module.addMemoryExport('asyncify_memory', 'continuation_stack')
    const globals = []
    for (let index = 0; index < module.getNumGlobals(); index++) {
      const info = binaryen.getGlobalInfo(module.getGlobalByIndex(index))
      if (!info.mutable) continue
      const exported = `saved_global_${index}`
      module.addGlobalExport(info.name, exported)
      globals.push(exported)
    }
    assert(module.validate())
    const bytes = module.emitBinary()
    return { module: new WebAssembly.Module(/** @type {BufferSource} */ (bytes)), globals, hash: hash(bytes) }
  } finally {
    for (const [key, value] of old) binaryen.setPassArgument(key, value)
    module.dispose()
  }
}

// Every foreign function that can carry an unwinding call is explicitly marked.
const kernelCode = compile(kernelWat, ['host.poll', 'user.enter'])
const userCode = compile(userWat, ['host.poll', 'linux.syscall'])

function encodeMemory(memory) {
  return Buffer.from(new Uint8Array(memory.buffer)).toString('base64')
}

function readInstance(instance, code) {
  return {
    memory: encodeMemory(instance.exports.memory),
    stack: encodeMemory(instance.exports.continuation_stack),
    globals: code.globals.map(name => [name, instance.exports[name].value]),
  }
}

function restoreInstance(instance, snapshot) {
  new Uint8Array(instance.exports.memory.buffer).set(Buffer.from(snapshot.memory, 'base64'))
  new Uint8Array(instance.exports.continuation_stack.buffer).set(Buffer.from(snapshot.stack, 'base64'))
  for (const [name, value] of snapshot.globals) instance.exports[name].value = value
}

function initialiseStack(instance) {
  const view = new DataView(instance.exports.continuation_stack.buffer)
  view.setUint32(0, 8, true)
  view.setUint32(4, stackPages * 65536, true)
}

function run(n, schedule, { omitHostState = false } = {}) {
  /** @type {any} */
  let saved = null
  let step = 0
  const checkpointHashes = []
  for (;;) {
    assert(step < 512, 'finite test must finish')
    // Both instances and the shared memory are newly allocated for every quantum.
    const memory = new WebAssembly.Memory({ initial: 1, maximum: 4, shared: true })
    const active = []
    const instances = {}
    const hostState = saved && !omitHostState ? structuredClone(saved.host) : { entropy: 19, events: [] }
    let remaining = schedule[step % schedule.length]
    let yielded = false
    const enter = (name, fn, argument) => {
      active.push(name)
      try { return fn(argument) } finally { assert.equal(active.pop(), name) }
    }
    const poll = () => {
      const current = instances[active.at(-1)]
      if (current.exports.asyncify_get_state() === 2) {
        // The leaf checkpoint ends rewind for every unique instance in the
        // reconstructed chain, including a reentered kernel instance.
        for (const name of new Set(active)) instances[name].exports.asyncify_stop_rewind()
        return
      }
      if (--remaining > 0) return
      yielded = true
      for (const name of new Set(active)) instances[name].exports.asyncify_start_unwind(0)
    }
    instances.kernel = new WebAssembly.Instance(kernelCode.module, {
      env: { memory },
      user: { enter: value => enter('user', instances.user.exports.start, value) },
      host: {
        poll,
        entropy: () => { hostState.entropy = (hostState.entropy * 31 + 17) & 0x7fff; return hostState.entropy },
        emit: value => { hostState.events.push(value) },
      },
    })
    instances.user = new WebAssembly.Instance(userCode.module, {
      linux: { syscall: value => enter('kernel', instances.kernel.exports.syscall, value) },
      host: { poll },
    })
    if (saved) {
      restoreInstance(instances.kernel, saved.kernel)
      restoreInstance(instances.user, saved.user)
      for (const name of saved.suspended) instances[name].exports.asyncify_start_rewind(0)
    } else {
      initialiseStack(instances.kernel)
      initialiseStack(instances.user)
    }
    const value = enter('kernel', instances.kernel.exports.boot, n)
    assert.deepEqual(active, [])
    if (!yielded) {
      return {
        value,
        kernelMemory: hash(new Uint8Array(memory.buffer)),
        userMemory: hash(new Uint8Array(/** @type {WebAssembly.Memory} */ (instances.user.exports.memory).buffer)),
        kernelCalls: /** @type {WebAssembly.Global} */ (instances.kernel.exports.calls).value,
        userCalls: /** @type {WebAssembly.Global} */ (instances.user.exports.calls).value,
        host: hostState,
        quanta: step + 1,
        checkpointHashes,
      }
    }
    const suspended = Object.keys(instances).filter(name => instances[name].exports.asyncify_get_state() === 1)
    for (const name of suspended) instances[name].exports.asyncify_stop_unwind()
    saved = {
      format: 'chronolog-cross-module-probe/v1',
      kernelHash: kernelCode.hash, userHash: userCode.hash, n,
      suspended,
      kernel: readInstance(instances.kernel, kernelCode),
      user: readInstance(instances.user, userCode),
      host: hostState,
    }
    // No original instance, memory, JS stack or closure crosses this boundary.
    const serialized = JSON.stringify(saved)
    checkpointHashes.push(hash(serialized))
    saved = JSON.parse(serialized)
    step++
  }
}

const observable = result => {
  const observation = { ...result }
  delete observation.quanta
  delete observation.checkpointHashes
  return observation
}
const results = []
for (const n of [1, 3, 17, 47]) {
  const reference = run(n, [1_000_000])
  assert.deepEqual(reference.host.events, Array.from({ length: n }, (_, index) => index + 1))
  assert.equal(reference.kernelCalls, 1)
  assert.equal(reference.userCalls, 1)
  for (const schedule of [[1], [2], [7], [1, 4, 2, 9]]) {
    const resumed = run(n, schedule)
    assert.deepEqual(observable(resumed), observable(reference))
    assert.deepEqual(resumed, run(n, schedule), 'identical schedules produce identical serialized checkpoints')
    results.push({ n, schedule, quanta: resumed.quanta, finalHash: hash(JSON.stringify(observable(resumed))) })
  }
}
// A negative control proves that the oracle notices forgotten runtime state.
assert.notDeepEqual(observable(run(17, [2], { omitHostState: true })), observable(run(17, [1_000_000])))
process.stdout.write(`${JSON.stringify({
  format: 'chronolog-cross-module-probe-result/v1',
  kernelHash: kernelCode.hash,
  userHash: userCode.hash,
  cases: results,
  checks: {
    freshInstances: true, sharedKernelMemory: true, reentrantKernelUserKernel: true,
    completedHostOperationsExactlyOnce: true, serializedHostEntropy: true,
    fixedScheduleSnapshotsEqual: true, changingQuantumSchedule: true,
    automaticallyInsertedSafePoints: false, actualLinuxKernel: false,
    concurrentSharedMemory: false, arbitraryHostImports: false,
  },
}, null, 2)}\n`)
