/** Programs in which processes hand each other descriptors over Unix sockets, for the runtime's tests and those of its proofs. */
import binaryen from 'binaryen'

const AGAIN = 6, BADF = 8, INVAL = 28, MFILE = 33, OPNOTSUPP = 58
const STREAM = 1, DGRAM = 2, PEEK = 1, DONT_WAIT = 2
export const DESCRIPTOR_PASSING_MEMORY = 4 * 65_536
const MEMORY = DESCRIPTOR_PASSING_MEMORY

type Arg = number | string
const value = (a: Arg): string => typeof a === 'number' ? `(i32.const ${a})` : a
const call = (name: string, ...args: Arg[]): string => `(call $${name} ${args.map(value).join(' ')})`
const at = (address: number): string => `(i32.load (i32.const ${address}))`
const put = (address: number, what: Arg): string => `(i32.store (i32.const ${address}) ${value(what)})`
/** Where the program has its data: `abcdefgh`, the address `s`, the answer of the last receive, and what came. */
const TEXT = 64, NAME = 80, GOT = 200, CAME = 600, FDS = 1_000, DATA = 3_000

/** The program that `body` makes. The number of the first check that fails is its exit code. */
function program(body: (check: (what: string, is: Arg) => string) => string): Uint8Array {
  let checks = 0
  const main = body((what, is) => `(if (i32.ne ${what} ${value(is)}) (then (call $exit (i32.const ${++checks})))) (call $works)`)
  const imports = (module: string, functions: Readonly<Record<string, number>>) =>
    Object.entries(functions).map(([name, n]) => `(import "${module}" "${name}" (func $${name} (param${' i32'.repeat(n)}) (result i32)))`).join('\n')
  const module = binaryen.parseText(`(module
    ${imports('wasi_snapshot_preview1', { fd_read: 4, fd_write: 4, fd_close: 1, fd_fdstat_set_flags: 2 })}
    ${imports('wasi_ext', { pipe: 2, fork: 2, waitpid: 3, sock_open: 3, sock_pair: 2, sock_bind: 3, sock_listen: 2, sock_connect: 3, sock_send: 7, sock_recv: 7, sock_send_fds: 9, sock_recv_fds: 9 })}
    (import "wasi_snapshot_preview1" "path_open" (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_seek" (func $fd_seek (param i32 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (memory (export "memory") ${MEMORY / 65_536})
    (data (i32.const ${TEXT}) "abcdefgh") (data (i32.const ${NAME}) "s") (data (i32.const 84) "mnt/f")
    (func $rw (param $fd i32) (param $to i32) (param $n i32) (param $write i32) (result i32)
      (i32.store (i32.const 0) (local.get $to)) (i32.store (i32.const 4) (local.get $n))
      (if (result i32) (local.get $write)
        (then (call $fd_write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const ${GOT})))
        (else (call $fd_read (local.get $fd) (i32.const 0) (i32.const 1) (i32.const ${GOT})))))
    ;; Long enough that a job can be saved between any two calls
    (func $works (local $i i32) (loop $on (br_if $on (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 40)))))
    ;; Puts the read end of the pipe 253 times
    (func $fill (param $to i32) (local $i i32)
      (loop $on
        (i32.store (i32.add (local.get $to) (i32.mul (local.get $i) (i32.const 4))) (i32.load (i32.const 100)))
        (br_if $on (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 253)))))
    (func (export "_start") ${main}))`)
  try {
    module.setFeatures(binaryen.Features.All)
    if (module.validate() !== 1) throw new Error('a test program is not valid')
    return module.emitBinary()
  } finally { module.dispose() }
}

/** Sends `length` letters from `from` on, with the descriptors that are at `FDS`. */
const send = (fd: Arg, from: number, length: number, fds: readonly Arg[] = [], flags = 0): string =>
  `(block (result i32) ${fds.map((sent, i) => put(FDS + 4 * i, sent)).join(' ')} ${call('sock_send_fds', fd, TEXT + from, length, flags, 0, 0, FDS, fds.length, GOT)})`
const receive = (fd: Arg, length: number, flags = 0, room = 8): string => call('sock_recv_fds', fd, DATA, length, flags, 0, 0, CAME, room, GOT)
const LOST = -(2 ** 31)
const [bytes, descriptors] = [at(GOT), at(GOT + 12)]
const byte = (i: number): string => `(i32.load8_u (i32.const ${DATA + i}))`
const letter = (i: number): number => 97 + i
const read = (fd: Arg, length = 8): string => call('rw', fd, DATA, length, 0)
const write = (fd: Arg, length: number): string => call('rw', fd, TEXT, length, 1)
/** A pipe, a pair of sockets: where their numbers are. */
const [R, W, A, B] = [at(100), at(104), at(108), at(112)]

/** What each shows, and its file among the proofs' fixtures (`posix-v1`); `quantum`: how much fuel a step gets, so that a job is saved often in it. All exit with 0. */
export const DESCRIPTOR_PASSING: readonly { readonly file: string; readonly name: string; readonly quantum: number; readonly program: () => Uint8Array }[] = [
  { file: 'passing-bytes', name: 'gives a descriptor with the bytes that it was sent with, however they are read', quantum: 100, program: () => program(check => [
    check(call('pipe', 100, 0), 0), check(call('sock_pair', STREAM, 108), 0),
    check(send(A, 0, 2), 0), check(send(A, 2, 2, [R]), 0), check(send(A, 4, 2), 0), check(send(A, 6, 1, [W, R]), 0),
    // What came before it is read without it
    check(receive(B, 2), 0), check(bytes, 2), check(byte(1), letter(1)), check(descriptors, 0),
    check(send(A, 0, 1), 0),
    // To look at it takes nothing away, and gives a descriptor as on Linux
    check(receive(B, 8, PEEK), 0), check(bytes, 2), check(descriptors, 1), check(call('fd_close', at(CAME)), 0),
    // A read ends where what it was sent with does
    check(receive(B, 64), 0), check(bytes, 2), check(byte(0), letter(2)), check(descriptors, 1), put(120, at(CAME)),
    // It reads on over what has none, and brings the two of the next message
    check(receive(B, 64), 0), check(bytes, 3), check(byte(2), letter(6)), check(descriptors, 2), put(124, at(CAME)),
    check(receive(B, 64), 0), check(bytes, 1), check(descriptors, 0),
    check(`(i32.eq ${at(120)} ${R})`, 0),
    check(write(at(124), 3), 0), check(read(at(120)), 0), check(bytes, 3), check(byte(2), letter(2)),
    // Without a byte none goes, and without a descriptor it is a send as any other
    check(send(A, 0, 0, [R]), 0), check(send(A, 0, 1), 0), check(receive(B, 8), 0), check(bytes, 1), check(descriptors, 0),
  ].join('\n')) },
  { file: 'passing-datagrams', name: 'gives a datagram its own descriptors, also an empty one', quantum: 100, program: () => program(check => [
    check(call('pipe', 100, 0), 0), check(call('sock_pair', DGRAM, 108), 0),
    check(send(A, 0, 1), 0), check(send(A, 1, 4, [R]), 0), check(send(A, 0, 0, [W]), 0), check(send(A, 5, 1, [R]), 0), check(send(A, 6, 1), 0),
    check(receive(B, 8), 0), check(bytes, 1), check(descriptors, 0),
    // Of the datagram that does not fit, the rest is lost but not the descriptor
    check(receive(B, 2), 0), check(bytes, 2), check(at(GOT + 8), 4), check(descriptors, 1), put(120, at(CAME)),
    check(receive(B, 8), 0), check(bytes, 0), check(descriptors, 1), put(124, at(CAME)),
    // One that is read as if it had none has lost it
    check(read(B), 0), check(bytes, 1),
    check(receive(B, 8), 0), check(bytes, 1), check(descriptors, 0),
    check(write(at(124), 3), 0), check(read(at(120)), 0), check(bytes, 3),
  ].join('\n')) },
  { file: 'passing-open', name: 'keeps what is on its way open, and closes what nobody gets', quantum: 100, program: () => program(check => [
    check(call('pipe', 100, 0), 0), check(call('sock_pair', STREAM, 108), 0), check(call('fd_fdstat_set_flags', R, 4), 0),
    // The same end twice on its way, and nowhere else
    check(send(A, 0, 1, [W]), 0), check(send(A, 1, 1, [W]), 0), check(call('fd_close', W), 0),
    check(read(R), AGAIN),
    check(receive(B, 1), 0), check(descriptors, 1), check(call('fd_close', at(CAME)), 0),
    check(read(R), AGAIN),
    // Who reads past the second without asking for it closes it
    check(call('sock_recv', B, DATA, 1, 0, 0, 0, GOT), 0), check(read(R), 0), check(bytes, 0),
    check(call('fd_close', R), 0),
    // Without room for it, it is lost as well, and the highest bit says so
    check(call('pipe', 100, 0), 0), check(call('fd_fdstat_set_flags', R, 4), 0), check(send(A, 0, 1, [W, W]), 0), check(call('fd_close', W), 0),
    check(receive(B, 1, 0, 1), 0), check(descriptors, LOST + 1), check(read(R), AGAIN), check(call('fd_close', at(CAME)), 0), check(read(R), 0), check(bytes, 0),
    check(call('fd_close', R), 0),
    // A socket goes with what is on its way to it: here one that is itself on its way to another
    check(call('pipe', 100, 0), 0), check(call('fd_fdstat_set_flags', R, 4), 0), check(call('sock_pair', STREAM, 132), 0),
    check(send(at(132), 0, 1, [W]), 0), check(send(A, 0, 1, [at(136)]), 0),
    check(call('fd_close', W), 0), check(call('fd_close', at(132)), 0), check(call('fd_close', at(136)), 0),
    check(read(R), AGAIN), check(call('fd_close', B), 0), check(read(R), 0), check(bytes, 0), check(call('fd_close', R), 0), check(call('fd_close', A), 0),
    // So does a connection that nobody accepted
    check(call('pipe', 100, 0), 0), check(call('fd_fdstat_set_flags', R, 4), 0),
    check(call('sock_open', 1, STREAM, 132), 0), check(call('sock_bind', at(132), NAME, 1), 0), check(call('sock_listen', at(132), 4), 0),
    check(call('sock_open', 1, STREAM, 136), 0), check(call('sock_connect', at(136), NAME, 1), 0),
    check(send(at(136), 0, 1, [W]), 0), check(call('fd_close', W), 0), check(read(R), AGAIN),
    check(call('fd_close', at(132)), 0), check(read(R), 0), check(bytes, 0),
  ].join('\n')) },
  { file: 'passing-connected', name: 'passes a socket that is connected while it is on its way, and an open file with its place in it', quantum: 100, program: () => program(check => [
    check(call('sock_pair', STREAM, 108), 0),
    check(call('sock_open', 1, STREAM, 132), 0), check(call('sock_bind', at(132), NAME, 1), 0), check(call('sock_listen', at(132), 4), 0),
    check(call('sock_open', 1, STREAM, 136), 0), check(send(A, 0, 1, [at(136)]), 0),
    check(call('sock_connect', at(136), NAME, 1), 0), check(call('fd_close', at(136)), 0),
    check(receive(B, 1), 0), check(descriptors, 1), check(write(at(CAME), 2), 0), check(bytes, 2),
    // A file that was written, set back to its second byte and closed
    check(`(call $path_open (i32.const 3) (i32.const 0) (i32.const 84) (i32.const 5) (i32.const 9) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 140))`, 0),
    check(write(at(140), 5), 0), check(`(call $fd_seek ${at(140)} (i64.const 1) (i32.const 0) (i32.const 208))`, 0),
    check(send(A, 0, 1, [at(140)]), 0), check(call('fd_close', at(140)), 0),
    check(receive(B, 1), 0), check(descriptors, 1), check(read(at(CAME)), 0), check(bytes, 4), check(byte(0), letter(1)),
  ].join('\n')) },
  { file: 'passing-forked', name: 'gives a descriptor to another process with the first part of a message that has to wait for room', quantum: 100, program: () => program(check => [
    check(call('pipe', 100, 0), 0), check(call('sock_pair', STREAM, 108), 0), check(call('fork', 0, 144), 0),
    `(if (i32.eqz ${at(144)}) (then`,
    check(call('fd_close', W), 0), check(call('fd_close', A), 0),
    check(receive(B, 1), 0), check(bytes, 1), check(descriptors, 1), check(call('fd_write', at(CAME), 0, 0, GOT), 0),
    // The rest of it, to its end
    put(148, 1), '(loop $on', check(call('sock_recv', B, 131_072, 65_536, 0, 0, 0, GOT), 0), put(148, `(i32.add ${at(148)} ${bytes})`), `(br_if $on ${bytes}))`,
    check(at(148), 100_000), call('exit', 0), '))',
    check(call('fd_close', B), 0), put(FDS, W),
    check(call('sock_send_fds', A, 4_096, 100_000, 0, 0, 0, FDS, 1, GOT), 0), check(bytes, 100_000), check(call('fd_close', A), 0),
    check(call('waitpid', at(144), 152, 0), 0), check(at(152), 0),
  ].join('\n')) },
  { file: 'passing-refused', name: 'refuses what is no descriptor, what goes over no Unix socket, and more than may be on their way', quantum: 3_000, program: () => program(check => [
    check(call('pipe', 100, 0), 0), check(call('sock_pair', STREAM, 108), 0),
    check(send(A, 0, 1, [R, 999]), BADF), check(send(R, 0, 1, [R]), 57),
    check(call('sock_send_fds', A, TEXT, 1, 0, 0, 0, FDS, 254, GOT), INVAL), check(call('sock_send_fds', A, TEXT, 1, 0, 0, 0, FDS, -1, GOT), INVAL),
    check(call('sock_send_fds', A, TEXT, 1, 0, 0, 0, MEMORY - 4, 2, GOT), 21), check(receive(B, 1, 4), INVAL),
    check(call('sock_open', 2, DGRAM, 132), 0), check(send(at(132), 0, 1, [R]), OPNOTSUPP),
    // Nothing of those has gone
    check(receive(B, 1, DONT_WAIT), AGAIN),
    // 32 messages of 253 are 8,096: 96 more are as many as may be
    `(call $fill (i32.const ${FDS}))`,
    put(148, 0), '(loop $on', check(call('sock_send_fds', A, TEXT, 1, 0, 0, 0, FDS, 253, GOT), 0), put(148, `(i32.add ${at(148)} (i32.const 1))`), `(br_if $on (i32.lt_u ${at(148)} (i32.const 32))))`,
    check(call('sock_send_fds', A, TEXT, 1, 0, 0, 0, FDS, 97, GOT), MFILE), check(call('sock_send_fds', A, TEXT, 1, 0, 0, 0, FDS, 96, GOT), 0),
    check(send(A, 0, 1, [R]), MFILE), check(send(A, 0, 1), 0),
    check(receive(B, 1), 0), check(descriptors, LOST + 8), check(call('sock_send_fds', A, TEXT, 1, 0, 0, 0, FDS, 253, GOT), 0),
    // To one that is gone, nothing goes
    check(call('fd_close', B), 0), check(send(A, 0, 1, [R]), 64),
  ].join('\n')) },
]
