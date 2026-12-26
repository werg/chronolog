import binaryen from 'binaryen'
import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import {
  clearPureWasiProcV3Memo, executeWasiProcV3, putWasiProcV3Descriptor, putWasmContinuationProgram,
  WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
} from '@chronolog/materializer'
import { admitPrincipal, createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
import { casRef, parseCasRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { compileWasmContinuation } from '../../materializer/src/wasm-continuation-compiler.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

function wasm(wat: string) {
  const module = binaryen.parseText(wat)
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

const io = `
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))`
const child = `(module ${io}
  (import "wasi_snapshot_preview1" "args_sizes_get" (func $args (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1 2)
  (func (export "_start")
    (if (call $args (i32.const 16) (i32.const 20)) (then (unreachable)))
    (if (i32.ne (i32.load (i32.const 16)) (i32.const 2)) (then (unreachable)))
    (i32.store (i32.const 0) (i32.const 32)) (i32.store (i32.const 4) (i32.const 2))
    (if (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)) (then (unreachable)))
    (if (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)) (then (unreachable)))
    (call $exit (i32.const 263))))`

// The guest asserts each errno, data word and poll mask, independently of the host implementation.
const program = `(module ${io}
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_ext" "pipe" (func $pipe (param i32) (result i32)))
  (import "wasi_ext" "dup2" (func $dup (param i32 i32) (result i32)))
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "mmap" (func $map (param i32 i32 i32 i32 i32 i64 i32) (result i32)))
  (import "wasi_ext" "munmap" (func $unmap (param i32 i32) (result i32)))
  (import "wasi_ext" "mprotect" (func $protect (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "msync" (func $sync (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_open" (func $socket (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_bind" (func $bind (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_listen" (func $listen (param i32 i32) (result i32)))
  (import "wasi_ext" "sock_accept" (func $accept (param i32 i32) (result i32)))
  (import "wasi_ext" "sock_connect" (func $connect (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "poll_oneoff" (func $poll (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 2)
  (data (i32.const 64) "hi") (data (i32.const 72) "/pkg/echo") (data (i32.const 88) "echo\\00a\\00")
  (data (i32.const 96) "/mnt/f") (data (i32.const 112) "/tmp/s")
  (data (i32.const 128) "127.0.0.1:42") (data (i32.const 144) "192.0.2.1:42")
  (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
  (func $eq (param $a i32) (param $b i32) (call $ok (i32.ne (local.get $a) (local.get $b))))
  ;; Asks whether it can be read (1) or written (4) and expects that, an end (16) or an error (8).
  (func $pollOne (param $fd i32) (param $mask i32) (param $expect i32)
    (i64.store (i32.const 200) (i64.const 5)) (i64.store (i32.const 208) (i64.const 0)) (i64.store (i32.const 216) (i64.const 0))
    (i32.store8 (i32.const 208) (select (i32.const 1) (i32.const 2) (i32.eq (local.get $mask) (i32.const 1))))
    (i32.store (i32.const 216) (local.get $fd))
    (call $ok (call $poll (i32.const 200) (i32.const 248) (i32.const 1) (i32.const 24)))
    (call $eq (i32.load (i32.const 24)) (i32.const 1))
    (call $eq (i32.load16_u (i32.const 256)) (select (i32.const 64) (i32.const 0) (i32.eq (local.get $expect) (i32.const 8))))
    (call $eq (i32.load16_u (i32.const 272)) (i32.ge_u (local.get $expect) (i32.const 8))))
  (func $send (param $fd i32) (result i32)
    (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 2))
    (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))
  (func $receive (param $fd i32) (param $len i32)
    (i32.store (i32.const 0) (i32.const 68)) (i32.store (i32.const 4) (i32.const 2))
    (i32.store (i32.const 68) (i32.const 0))
    (call $ok (call $read (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))
    (call $eq (i32.load (i32.const 8)) (local.get $len))
    (if (local.get $len) (then (call $eq (i32.load16_u (i32.const 68)) (i32.const 0x6968)))))
  (func $pipeline
    (call $ok (call $pipe (i32.const 32))) (call $ok (call $pipe (i32.const 40)))
    (call $ok (call $send (i32.load (i32.const 36))))
    (call $ok (call $close (i32.load (i32.const 36))))
    ;; dup2(input, 0), dup2(output, 1), close(output)
    (i32.store (i32.const 160) (i32.const 1)) (i32.store (i32.const 164) (i32.load (i32.const 32)))
    (i32.store (i32.const 172) (i32.const 1)) (i32.store (i32.const 176) (i32.load (i32.const 44)))
    (i32.store (i32.const 180) (i32.const 1)) (i32.store (i32.const 184) (i32.const 2))
    (i32.store (i32.const 188) (i32.load (i32.const 44)))
    (call $ok (call $spawn (i32.const 72) (i32.const 9) (i32.const 88) (i32.const 7) (i32.const 160) (i32.const 3) (i32.const 48)))
    (call $ok (call $dup (i32.load (i32.const 44)) (i32.const 11)))
    (call $ok (call $close (i32.load (i32.const 44))))
    (call $pollOne (i32.load (i32.const 40)) (i32.const 1) (i32.const 1))
    (call $ok (call $wait (i32.load (i32.const 48)) (i32.const 52) (i32.const 0)))
    (call $eq (i32.load (i32.const 52)) (i32.const 1792))
    ;; A second reap must be ECHILD. Make a violation observable as extra output, not a trap.
    (if (i32.ne (call $wait (i32.load (i32.const 48)) (i32.const 52) (i32.const 0)) (i32.const 12))
      (then (call $ok (call $send (i32.const 1)))))
    (call $receive (i32.load (i32.const 40)) (i32.const 2))
    (call $ok (call $dup (i32.const 1) (i32.const 12)))
    (call $ok (call $write (i32.const 12) (i32.const 0) (i32.const 1) (i32.const 8)))
    (call $ok (call $close (i32.const 11)))
    (call $pollOne (i32.load (i32.const 40)) (i32.const 1) (i32.const 16))
    (call $receive (i32.load (i32.const 40)) (i32.const 0))
    (call $ok (call $pipe (i32.const 32))) (call $ok (call $close (i32.load (i32.const 32))))
    (call $pollOne (i32.load (i32.const 36)) (i32.const 4) (i32.const 8))
    (call $eq (call $send (i32.load (i32.const 36))) (i32.const 64)))
  (func $mapping (local $a i32)
    (call $ok (call $map (i32.const 0) (i32.const 4096) (i32.const 3) (i32.const 34) (i32.const -1) (i64.const 0) (i32.const 32)))
    (local.set $a (i32.load (i32.const 32))) (call $eq (local.get $a) (i32.const 61440))
    (call $eq (i32.load (local.get $a)) (i32.const 0)) (i32.store (local.get $a) (i32.const -1))
    (call $ok (call $unmap (local.get $a) (i32.const 4096)))
    (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 96) (i32.const 6) (i32.const 9) (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 32)))
    (call $ok (call $dup (i32.load (i32.const 32)) (i32.const 20)))
    (call $ok (call $send (i32.const 20))) (call $ok (call $send (i32.load (i32.const 32))))
    (call $eq (call $map (i32.const 0) (i32.const 4) (i32.const 3) (i32.const 1) (i32.const 20) (i64.const 1) (i32.const 36)) (i32.const 28))
    (call $ok (call $map (i32.const 0) (i32.const 4) (i32.const 3) (i32.const 2) (i32.const 20) (i64.const 0) (i32.const 36)))
    (i32.store (local.get $a) (i32.const -1)) (call $ok (call $sync (local.get $a) (i32.const 4) (i32.const 4)))
    (call $ok (call $unmap (local.get $a) (i32.const 4)))
    (call $ok (call $map (i32.const 0) (i32.const 4) (i32.const 3) (i32.const 1) (i32.const 20) (i64.const 0) (i32.const 36)))
    (call $eq (i32.load (local.get $a)) (i32.const 0x69686968))
    (call $ok (call $close (i32.load (i32.const 32)))) (call $ok (call $close (i32.const 20)))
    (i32.store8 (local.get $a) (i32.const 72))
    (call $ok (call $protect (local.get $a) (i32.const 4) (i32.const 1)))
    (call $eq (call $sync (local.get $a) (i32.const 4) (i32.const 4)) (i32.const 2))
    (call $ok (call $protect (local.get $a) (i32.const 4) (i32.const 3)))
    (call $ok (call $sync (local.get $a) (i32.const 4) (i32.const 4)))
    (call $ok (call $unmap (local.get $a) (i32.const 4)))
    (call $eq (call $sync (local.get $a) (i32.const 4) (i32.const 4)) (i32.const 28)))
  (func $local (param $domain i32) (param $type i32) (param $addr i32) (param $len i32)
    (local $server i32) (local $client i32) (local $receiver i32)
    (call $ok (call $socket (local.get $domain) (local.get $type) (i32.const 32)))
    (call $ok (call $socket (local.get $domain) (local.get $type) (i32.const 36)))
    (local.set $server (i32.load (i32.const 32))) (local.set $client (i32.load (i32.const 36)))
    (if (i32.eq (local.get $domain) (i32.const 2)) (then
      (call $eq (call $bind (local.get $server) (i32.const 144) (i32.const 12)) (i32.const 2))
      (call $eq (call $connect (local.get $client) (i32.const 144) (i32.const 12)) (i32.const 2))))
    ;; Nobody is there: a UDP socket is connected to an address, and only what it sends is refused
    (call $eq (call $connect (local.get $client) (local.get $addr) (local.get $len)) (select (i32.const 0) (i32.const 14) (i32.and (i32.eq (local.get $domain) (i32.const 2)) (i32.eq (local.get $type) (i32.const 2)))))
    (call $ok (call $bind (local.get $server) (local.get $addr) (local.get $len)))
    (if (i32.eq (local.get $type) (i32.const 1)) (then (call $ok (call $listen (local.get $server) (i32.const 1)))))
    (call $ok (call $connect (local.get $client) (local.get $addr) (local.get $len)))
    (call $pollOne (local.get $client) (i32.const 4) (i32.const 4))
    (call $ok (call $send (local.get $client)))
    (call $pollOne (local.get $server) (i32.const 1) (i32.const 1))
    (local.set $receiver (local.get $server))
    (if (i32.eq (local.get $type) (i32.const 1)) (then
      (call $ok (call $accept (local.get $server) (i32.const 40)))
      (local.set $receiver (i32.load (i32.const 40))) (call $ok (call $close (local.get $server)))))
    (call $pollOne (local.get $receiver) (i32.const 1) (i32.const 1))
    (call $receive (local.get $receiver) (i32.const 2))
    (call $ok (call $close (local.get $client)))
    (if (i32.eq (local.get $type) (i32.const 1)) (then
      (call $pollOne (local.get $receiver) (i32.const 1) (i32.const 16))
      ;; Over TCP the first that is sent to nobody is lost, and the next one is refused
      (if (i32.eq (local.get $domain) (i32.const 2)) (then (call $ok (call $send (local.get $receiver)))))
      (call $eq (call $send (local.get $receiver)) (i32.const 64))))
    (call $ok (call $close (local.get $receiver))))
  (func (export "_start") (call $pipeline) (call $mapping)
    (call $local (i32.const 1) (i32.const 1) (i32.const 112) (i32.const 6))
    (call $local (i32.const 1) (i32.const 2) (i32.const 112) (i32.const 6))
    (call $local (i32.const 2) (i32.const 1) (i32.const 128) (i32.const 12))
    (call $local (i32.const 2) (i32.const 2) (i32.const 128) (i32.const 12))))`

async function install(cas: ContentAddressedStore, continuation = false) {
  const source = wasm(program)
  const ref = continuation ? await putWasmContinuationProgram(cas, await compileWasmContinuation(source, {
    maxMemoryBytes: 131072, allowWasi: true, stackMemoryBytes: 65536,
  }), 'public') : casRef(await cas.put(source, [], 'public'))
  return { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: ref,
    packages: { echo: casRef(await cas.put(wasm(child), [], 'public')) }, maxMemoryBytes: 131072, maxFuel: continuation ? 10_000_000 : 100_000 } as const
}
const expected = { exitCode: 0, stdout: 'hi', stderr: '', commands: [
  { command: 'writeFile', arguments: { path: '/f', base64: 'SGloaQ==', mode: 420 } },
] }

it('executes a child pipeline, shared file writeback and local-only stream/datagram sockets', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const descriptor = await install(cas)
  const run = (maxFuel: number) => executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { maxFuel } })
  const first = await run(100_000)
  expect(first.output).toMatchObject(expected)
  expect((await run(125)).output).toMatchObject({ rejected: 'wasi:fuel_exhausted' })
  expect(await run(100_000)).toEqual(first)
})

/** A server and its forked client, which each wait for the other. `serves`: what the first process does once it listens. */
const talks = (serves: string) => `(module ${io}
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_open" (func $socket (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_bind" (func $bind (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_listen" (func $listen (param i32 i32) (result i32)))
  (import "wasi_ext" "sock_accept" (func $accept (param i32 i32) (result i32)))
  (import "wasi_ext" "sock_connect" (func $connect (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_shutdown" (func $shutdown (param i32 i32) (result i32)))
  (import "wasi_ext" "sock_name" (func $name (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_send" (func $send (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_recv" (func $receive (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $c (mut i32) (i32.const 0))
  (data (i32.const 128) "127.0.0.1:0") (data (i32.const 64) "ask") (data (i32.const 72) "answer")
  (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
  (func $eq (param $a i32) (param $b i32) (call $ok (i32.ne (local.get $a) (local.get $b))))
  (func $serve
    (call $ok (call $accept (i32.load (i32.const 32)) (i32.const 40)))
    ;; The whole of what the other sends, and then its end
    (call $ok (call $receive (i32.load (i32.const 40)) (i32.const 300) (i32.const 64) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 240)))
    (call $eq (i32.load (i32.const 240)) (i32.const 3))
    (call $eq (i32.load (i32.const 300)) (i32.const 0x006b7361))
    (call $ok (call $receive (i32.load (i32.const 40)) (i32.const 300) (i32.const 64) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 240)))
    (call $eq (i32.load (i32.const 240)) (i32.const 0))
    (call $ok (call $send (i32.load (i32.const 40)) (i32.const 72) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 240)))
    (call $ok (call $close (i32.load (i32.const 40)))))
  (func $client
    (call $ok (call $socket (i32.const 2) (i32.const 1) (i32.const 36)))
    (call $ok (call $connect (i32.load (i32.const 36)) (i32.const 200) (i32.load (i32.const 44))))
    (call $ok (call $send (i32.load (i32.const 36)) (i32.const 64) (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 240)))
    (call $ok (call $shutdown (i32.load (i32.const 36)) (i32.const 2)))
    (i32.store (i32.const 0) (i32.const 300)) (i32.store (i32.const 4) (i32.const 64))
    (call $ok (call $read (i32.load (i32.const 36)) (i32.const 0) (i32.const 1) (i32.const 8)))
    (i32.store (i32.const 4) (i32.load (i32.const 8)))
    (call $ok (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
    (call $exit (i32.const 7)))
  (func (export "_start")
    (call $ok (call $socket (i32.const 2) (i32.const 1) (i32.const 32)))
    (call $ok (call $bind (i32.load (i32.const 32)) (i32.const 128) (i32.const 11)))
    (call $ok (call $listen (i32.load (i32.const 32)) (i32.const 2)))
    ;; The port that it got
    (call $ok (call $name (i32.load (i32.const 32)) (i32.const 0) (i32.const 200) (i32.const 32) (i32.const 44)))
    (call $eq (i32.load (i32.const 44)) (i32.const 15))
    ${serves}))`

it('lets a server wait for its client and the client for the answer, and a server that nobody calls is a deadlock', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const run = async (serves: string) => {
    const program = casRef(await cas.put(wasm(talks(serves)), [], 'public'))
    const descriptor = { format: 'chronolog-wasi-process-descriptor/v4', profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 131072, maxFuel: 10_000_000, processes: 'posix-processes-v1' } as const
    return (await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: {} })).output
  }
  const forks = '(call $ok (call $fork (i32.const 0) (i32.const 52))) (if (i32.eqz (i32.load (i32.const 52))) (then (call $client)))'
  const waits = '(call $ok (call $wait (i32.load (i32.const 52)) (i32.const 56) (i32.const 0))) (call $eq (i32.load (i32.const 56)) (i32.const 1792))'
  expect(await run(`${forks} (call $serve) ${waits}`)).toMatchObject({ exitCode: 0, stdout: 'answer' })
  // Two clients at one server, the second of which has long sent and waits when the first is served
  expect(await run(`${forks} ${forks} (call $serve) (call $serve) ${waits}`)).toMatchObject({ exitCode: 0, stdout: 'answeranswer' })
  expect(await run('(call $serve)')).toMatchObject({ rejected: 'wasi:deadlock' })

  // In a long-running job, where the client has connected and asked in an earlier step than the server accepts
  const works = '(loop $on (global.set $c (i32.add (global.get $c) (i32.const 1))) (br_if $on (i32.lt_u (global.get $c) (i32.const 400))))'
  const limits = { maxMemoryBytes: 131072, stackMemoryBytes: 65536 }
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm(talks(`${forks} ${works} (call $serve) ${waits}`)), { ...limits, allowWasi: true }), 'public')
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 131072, maxFuel: 10_000_000 }
  let first = ''
  const inSteps = async (quantumFuel: number) => {
    let checkpointRoot: string | null = null, stdout = '', fuel = 0
    for (let steps = 1; steps < 512; steps++) {
      const { output } = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start', quantumFuel, checkpointRoot } } })
      const step = output as { status: string; exitCode?: number; stdoutDelta?: string; checkpointRoot: string; quantumFuelUsed: number }
      stdout += step.stdoutDelta ?? ''
      fuel += step.quantumFuelUsed
      if (step.status === 'exited') return { steps, stdout, fuel, exitCode: step.exitCode }
      expect(step).toMatchObject({ status: 'suspended' })
      checkpointRoot = step.checkpointRoot
      if (steps === 1) first = new TextDecoder().decode((await cas.get(parseCasRef(checkpointRoot), 'public'))!.bytes)
    }
    throw new Error('the job did not end')
  }
  const whole = await inSteps(10_000_000), cut = await inSteps(500)
  expect(whole).toMatchObject({ steps: 1, stdout: 'answer', exitCode: 0 })
  expect(cut).toEqual({ ...whole, steps: cut.steps })
  expect(cut.steps).toBeGreaterThan(5)
  // The checkpoint has the connection that nobody accepted yet: one end of the pipe each way
  expect(first).toContain('"kept":[{"end":"read","pipe":2},{"end":"write","pipe":3}]')
})

it('maps more than 16 MiB at once where the memory has room, and answers ENOMEM where it has not', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const size = 24 * 1024 * 1024, pages = 520
  const map = `(call $map (i32.const 0) (i32.const ${size}) (i32.const 3) (i32.const 34) (i32.const -1) (i64.const 0) (i32.const 32))`
  const program = casRef(await cas.put(wasm(`(module
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (import "wasi_ext" "mmap" (func $map (param i32 i32 i32 i32 i32 i64 i32) (result i32)))
    (memory (export "memory") ${pages})
    (func (export "_start")
      (if ${map} (then (call $exit (i32.const 1))))
      (if (i32.ne (i32.load (i32.const 32)) (i32.const ${pages * 65_536 - size})) (then (call $exit (i32.const 2))))
      (i32.store (i32.add (i32.load (i32.const 32)) (i32.const ${size - 4})) (i32.const 7))
      (call $exit ${map})))`), [], 'public'))
  const { output } = await executeWasiProcV3({ cas, partition: 'public', context: {}, inputs: {},
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: pages * 65_536, maxFuel: 100_000_000 } })
  expect(output).toMatchObject({ exitCode: 48 })
})

it('restores open endpoints, aliases, wait status and mappings in fresh quantum instances', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const descriptor = await install(cas, true)
  const run = async (quantumFuel: number) => {
    let checkpointRoot: string | null = null, fuel = 0
    const commands = []
    for (let i = 0; i < 128; i++) {
      const { output } = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {},
        inputs: { quantum: { entry: '_start', quantumFuel, checkpointRoot } } })
      const step = output as { status: string; checkpointRoot: string; quantumFuelUsed: number; commands?: unknown[] }
      commands.push(...step.commands ?? [])
      fuel += step.quantumFuelUsed
      if (step.status === 'exited') {
        expect(step).toMatchObject({ exitCode: 0, stdout: 'hi', cumulativeFuelUsed: String(fuel) })
        expect(commands.at(-1)).toEqual(expected.commands[0])
        return { steps: i + 1, fuel }
      }
      expect(step).toMatchObject({ status: 'suspended' })
      checkpointRoot = step.checkpointRoot
    }
    throw new Error('continuation did not finish')
  }
  const uninterrupted = await run(10_000_000)
  const resumed = await run(32)
  expect(resumed.steps).toBeGreaterThan(5)
  expect(resumed.fuel).toBe(uninterrupted.fuel)
})

it('replicates identical wasi_ext outputs, fuel and state roots on independent executing peers', async context => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const alice = createLogIdentity(), bob = createLogIdentity()
  // The service signs the anchors: writes are final SLACK_MS after their author time
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK_MS, intervalMs: 0 }), creator: alice, creatorAccountId: 'alice', domains: [
    { domain: 'd', isDefaultDomain: true, topics: ['tool'] },
  ] })
  await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.id, accountId: 'bob', role: 'writer' })
  const open = async (identity: typeof alice) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(),
      syncIntervalMs: 0, derive: { policy: { mode: 'execute' }, attest: false } })
    context.onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const writer = await open(alice), reader = await open(bob)
  const descriptor = await putWasiProcV3Descriptor(writer.cas, await install(writer.cas))
  const reducer = `import { derive } from 'chronolog:derive';
    export default { reduce(state, tx, ctx) {
      const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: {}, context: {} });
      return { ok: true, state: out };
    }, query(state) { return state; } }`
  const module = casRef(await writer.cas.put(utf8(reducer), [], 'public'))
  expect((await writer.session.bindTopic({ topic: 'tool', domain: 'd', module, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
  await writer.sync()
  const op = await writer.submit({ updates: [{ topic: 'tool', command: 'run', input: {} }] })
  expect((await op.finalized()).outcome).toBe('accepted')
  await writer.sync()
  const output = await writer.query('tool', null)
  expect(output).toMatchObject({ ...expected, usage: { wasmOps: expect.any(Number) } })
  clearPureWasiProcV3Memo()
  await reader.sync()
  expect(await reader.query('tool', null)).toEqual(output)
  expect(reader.session.computeStateRoot()).toBe(writer.session.computeStateRoot())
})
