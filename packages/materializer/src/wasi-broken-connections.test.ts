// Connections that break off (docs/WASI_PROCESSES.md, "sock_shutdown"): what Linux 7.0 says to the side that is left, in every way to run a program.
import { afterEach, describe, expect, it } from 'vitest'
import { $, drop, fork, num, prints } from './wasi-job-test-fixture.js'
import { clearWarmContinuationInstances } from './wasi-proc-v3-quantum.js'

afterEach(() => { clearWarmContinuationInstances() })

const IN = 1, OUT = 4, ERR = 8, HUP = 16, RDHUP = 0x2000, BROKEN = IN | OUT | ERR | HUP | RDHUP
const INVAL = 28, CONNRESET = 15, NOTCONN = 53, PIPE = 64
/** `$tcp` and `$unix` connect two: the ends lie at 40 and 44, and 40 has sent 5 bytes. */
const CONNECT = `
  (func $sent (drop (call $put (i32.load (i32.const 40)) 'hello')))
  (func $tcp (local $l i32)
    (if (call $sock_open (i32.const 2) (i32.const 1) (i32.const 48)) (then (unreachable))) (local.set $l (i32.load (i32.const 48)))
    (if (call $sock_bind (local.get $l) '127.0.0.1:80') (then (unreachable))) (if (call $sock_listen (local.get $l) (i32.const 4)) (then (unreachable)))
    (if (call $sock_open (i32.const 2) (i32.const 1) (i32.const 40)) (then (unreachable))) (if (call $sock_connect (i32.load (i32.const 40)) '127.0.0.1:80') (then (unreachable)))
    (if (call $sock_accept (local.get $l) (i32.const 44) (i32.const 0)) (then (unreachable))) (drop (call $close (local.get $l))) (call $sent))
  (func $unix (if (call $sock_pair (i32.const 1) (i32.const 40)) (then (unreachable))) (call $sent))
  ;; What poll_oneoff says of reading (1) and of writing (2): which, the errno and whether that is a hang-up
  (func $polls (param $fd i32) (local $at i32) (local $end i32)
    (memory.fill (i32.const 5120) (i32.const 0) (i32.const 192))
    (i32.store8 (i32.const 5128) (i32.const 1)) (i32.store (i32.const 5136) (local.get $fd)) (i32.store8 (i32.const 5176) (i32.const 2)) (i32.store (i32.const 5184) (local.get $fd))
    (if (call $poll (i32.const 5120) (i32.const 5216) (i32.const 2) (i32.const 16)) (then (unreachable)))
    (local.set $at (i32.const 5216)) (local.set $end (i32.add (i32.const 5216) (i32.shl (i32.load (i32.const 16)) (i32.const 5))))
    (loop $l (if (i32.lt_u (local.get $at) (local.get $end)) (then
      (call $num (i32.load8_u offset=10 (local.get $at))) (call $num (i32.load16_u offset=8 (local.get $at))) (call $num (i32.load16_u offset=24 (local.get $at)))
      (local.set $at (i32.add (local.get $at) (i32.const 32))) (br $l)))))
  (func $polled (local $e i32)
    (local.set $e (call $epoll)) (call $add (local.get $e) (i32.load (i32.const 44)) (i32.const ${IN | OUT | RDHUP})) (call $due (local.get $e) (i32.const 0)) (drop (call $close (local.get $e))))`
const A = '(i32.load (i32.const 40))', B = '(i32.load (i32.const 44))'
const close = (fd: string) => drop($('close', fd)), put = (fd: string) => num(`(call $put ${fd} 'x')`), say = $('show', B)
/** The number of the socket that is polled, and what for. */
const at = (fd: number, events: number) => `${fd} :${events} ; `
const lingers = drop($('sock_shutdown', A, 4)), unread = `${drop(`(call $put ${B} 'x')`)}`
const run = (body: string) => prints(body, undefined, undefined, CONNECT, '(import "wasi_ext" "sock_shutdown" (func $sock_shutdown (param i32 i32) (result i32)))')

describe('a connection', () => {
  it.each([
    ['of TCP that is to break', 'tcp', lingers, BROKEN, `E${CONNRESET} EOF `, `${CONNRESET} ${PIPE} `],
    ['of TCP with something unread', 'tcp', unread, BROKEN, `E${CONNRESET} EOF `, `${CONNRESET} ${PIPE} `],
    ['of TCP otherwise', 'tcp', '', IN | OUT | RDHUP, 'EOF EOF ', `0 ${PIPE} `],
    ['over a Unix socket with something unread', 'unix', unread, BROKEN, `E${CONNRESET} EOF `, `${PIPE} ${PIPE} `],
    ['over a Unix socket that is to break', 'unix', lingers, IN | OUT | HUP | RDHUP, 'EOF EOF ', `${PIPE} ${PIPE} `],
  ])('%s', async (_, connect, before, events, read, written) => {
    const fd = connect === 'tcp' ? 6 : 5, closed = `(call $${connect})${before}${close(A)}(call $polled)`
    expect(await run(`${closed}${say}${say}${say}`)).toBe(`${at(fd, events)}hello${read}`)
    expect(await run(`${closed}${put(B)}${put(B)}`)).toBe(`${at(fd, events)}${written}`)
  })

  it('breaks with the last descriptor only, and by the end of the process that has it', async () => {
    expect(await run(`(call $tcp)${lingers}${fork(`${close(B)}${close(A)}`)}${$('wait', '(local.get $pid)', 0)}${say}${put(B)}`)).toBe('0 hello0 ')
    expect(await run(`(call $tcp)${lingers}${fork(close(B))}${close(A)}${$('wait', '(local.get $pid)', 0)}${say}${say}`)).toBe(`0 helloE${CONNRESET} `)
  })

  it('wakes who waits, breaks while nobody has accepted it, and tells what is wrong once', async () => {
    const wrong = num($('sock_shutdown', B, 8))
    expect(await run(`(call $tcp)${lingers}${say}${fork(`${close(B)}${drop('(call $yield)')}`)}${close(A)}${say}${say}`)).toBe(`helloE${CONNRESET} EOF `)
    expect(await run(`(call $tcp)${lingers}${wrong}${close(A)}${wrong}${wrong}${say}${say}`)).toBe(`0 ${CONNRESET} 0 helloEOF `)
    expect(await run(`${drop($('sock_open', 1, 1, 40))}${drop(`(call $sock_bind ${A} 'l')`)}${drop($('sock_listen', A, 4))}${drop($('sock_open', 1, 1, 44))}${drop(`(call $sock_connect ${B} 'l')`)}
      ${close(A)}${say}${say}`)).toBe(`E${CONNRESET} EOF `)
  })

  it('hangs up once nothing goes either way any more, to poll as to epoll', async () => {
    const polls = $('polls', B), shut = drop($('sock_shutdown', B, 2)), open = (domain: number) => drop($('sock_open', domain, 1, 44))
    const both = (error: number, gone: number) => `1 ${error} ${gone} 2 ${error} ${gone} `
    const none = drop($('sock_open', 2, 2, 44))
    expect(await run(`(call $tcp)${close(A)}${polls}(call $polled)${shut}${polls}(call $polled)`)).toBe(`${both(0, 0)}${at(6, IN | OUT | RDHUP)}${both(0, 1)}${at(6, IN | OUT | HUP | RDHUP)}`)
    expect(await run(`(call $tcp)${shut}${polls}`)).toBe('1 0 0 2 0 0 ')
    expect(await run(`(call $unix)${drop($('sock_shutdown', A, 2))}${polls}${shut}${polls}`)).toBe(both(0, 0) + both(0, 1))
    expect(await run(`(call $unix)${close(A)}${polls}`)).toBe(both(0, 1))
    expect(await run(`(call $tcp)${lingers}${close(A)}${polls}`)).toBe(both(CONNRESET, 1))
    // Without a connection; a datagram socket needs none
    for (const domain of [1, 2]) expect(await run(`${open(domain)}${polls}(call $polled)`)).toBe(both(NOTCONN, 1) + at(4, OUT | HUP))
    expect(await run(`${none}${polls}(call $polled)`)).toBe(`2 0 0 ${at(4, OUT)}`)
  })

  it('ends as before when it is not to break any more, and refuses what is no way to close', async () => {
    expect(await run(`(call $tcp)${lingers}${num($('sock_shutdown', A, 0))}${num($('sock_shutdown', A, 5))}${close(A)}${say}${say}`)).toBe(`0 ${INVAL} helloEOF `)
  })
})
