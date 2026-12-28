// epoll, eventfd and signalfd (docs/WASI_PROCESSES.md, "Waiting for many descriptors"): what a program gets is the same in a one-shot run, in one
// step of a job and in many, and on a device that has only the checkpoint.
import { afterEach, describe, expect, it } from 'vitest'
import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { casRef, parseCasRef } from '@chronolog/records'
import { $, drop, fork, job, num, oneShot, prints, program, proves } from './wasi-job-test-fixture.js'
import { clearWarmContinuationInstances } from './wasi-proc-v3-quantum.js'

afterEach(() => { clearWarmContinuationInstances() })

const IN = 1, OUT = 4, ERR = 8, HUP = 16, RDHUP = 0x2000, EXCLUSIVE = 1 << 28, ONESHOT = 1 << 30, ET = 1 << 31
const ADD = 1, DELETE = 2, MODIFY = 3, SEMAPHORE = 1, NONBLOCK = 4
const [BADF, EXIST, INVAL, LOOP, NOENT, PERM, AGAIN, INTR] = [8, 20, 28, 32, 44, 63, 6, 27]
const TERM = 15, CHLD = 17, bit = (signal: number) => 1 << (signal - 1)
const n = '(local.get $n)', m = '(local.get $m)', s = '(local.get $s)', set = (name: string, value: string) => `(local.set $${name} ${value})`
/** A pipe whose ends lie at 40 and 44. */
const pipe = drop($('pipe', 40, 0)), R = '(i32.load (i32.const 40))', W = '(i32.load (i32.const 44))'
const put = (fd: string, text: string) => `(drop (call $put ${fd} '${text}'))`
const close = (fd: string) => drop($('close', fd))
/** What `$due` prints, as `fd:events` with the descriptors of a program that opens its first at 4. */
const said = (stdout: string): string[] => stdout.split(';').map(text => text.trim().replaceAll(/ ?: ?/gu, ':')).filter(text => text !== '')

describe('eventfd', () => {
  it('gives all that was added, or one at a time', async () => {
    expect(await prints(`${set('n', $('counter', 3, 0))}${num($('up', n, 4))}${$('down', n)}
      ${set('m', $('counter', 2, SEMAPHORE | NONBLOCK))}${$('down', m)}${$('down', m)}${$('down', m)}`)).toBe(`0 7 1 1 E${AGAIN} `)
  })

  it('makes a reader wait for a count, and a writer for room', async () => {
    expect(await prints(`${set('n', $('counter', 0, 0))}${fork(`${num($('up', n, 5))}`)}${$('down', n)}${$('wait', '(local.get $pid)', 0)}`)).toBe('0 5 0 ')
    // 2^64 - 2 is the most it holds: one more waits, or is refused
    const most = '(i64.store (i32.const 24) (i64.const -2))' + num($('put', n, 24, 8))
    expect(await prints(`${set('n', $('counter', 0, NONBLOCK))}${most}${num($('up', n, 1))}${$('down', n)}${num($('up', n, 1))}`)).toBe(`0 ${AGAIN} 4294967294 0 `)
  })

  it('refuses what is no count', async () => {
    expect(await prints(`${set('n', $('counter', 0, 0))}(i64.store (i32.const 24) (i64.const -1))${num($('put', n, 24, 8))}${num($('put', n, 24, 4))}
      ${num($('event_open', 0, 2, 16))}`)).toBe(`${INVAL} ${INVAL} ${INVAL} `)
  })
})

describe('signalfd', () => {
  it('reads the signals of its set, and leaves the others', async () => {
    expect(await prints(`${drop($('catch', bit(TERM), 0, 0, 0))}${set('n', $('signalfd', bit(TERM), NONBLOCK))}${$('down', n)}
      ${drop($('kill', 1, TERM))}${num($('get', n))}${num('(i32.load (i32.const 1024))')}${$('down', n)}`)).toBe(`E${AGAIN} 128 ${TERM} E${AGAIN} `)
  })

  it('makes a reader wait until a signal comes', async () => {
    expect(await prints(`${drop($('catch', bit(TERM), 0, 0, 0))}${set('n', $('signalfd', bit(TERM), 0))}
      ${fork(`${drop('(call $yield)')}${drop($('kill', 1, TERM))}`)}${num($('get', n))}${num('(i32.load (i32.const 1024))')}`)).toBe(`128 ${TERM} `)
  })

  it('gets another set, which only one of its own can', async () => {
    expect(await prints(`${drop($('catch', bit(TERM), 0, 0, 0))}${set('n', $('signalfd', bit(CHLD), NONBLOCK))}${drop($('kill', 1, TERM))}${$('down', n)}
      ${num($('sig_open', n, bit(TERM), 0, 0, 16))}${num($('get', n))}${pipe}${num($('sig_open', R, 0, 0, 0, 16))}${num($('sig_open', 99, 0, 0, 0, 16))}`))
      .toBe(`E${AGAIN} 0 128 ${INVAL} ${BADF} `)
  })
})

describe('epoll', () => {
  it('says what is ready for as long as it is', async () => {
    const out = await prints(`${pipe}${set('n', '(call $epoll)')}${$('add', n, R, IN)}${$('add', n, W, OUT)}
      ${$('due', n, 0)}${put(W, 'ab')}${$('due', n, 0)}${$('due', n, 0)}${$('show', R)}(call $say '; ')${$('due', n, 0)}`)
    expect(said(out)).toEqual([`5:${OUT}`, `4:${IN} 5:${OUT}`, `4:${IN} 5:${OUT}`, 'ab', `5:${OUT}`])
  })

  it('says once what is new with EPOLLET, and once in all with EPOLLONESHOT', async () => {
    const out = await prints(`${pipe}${set('n', '(call $epoll)')}${$('add', n, R, IN | ET)}
      ${put(W, 'a')}${$('due', n, 0)}${$('due', n, 0)}${put(W, 'b')}${$('due', n, 0)}
      ${num($('ctl', n, MODIFY, R, IN | ONESHOT))}${$('due', n, 0)}${put(W, 'c')}${$('due', n, 0)}${num($('ctl', n, MODIFY, R, IN | ONESHOT))}${$('due', n, 0)}`)
    expect(said(out)).toEqual([`4:${IN}`, `4:${IN}`, `0 4:${IN}`, `0 4:${IN}`])
  })

  it('waits for what comes, and hears of the end', async () => {
    const out = await prints(`${pipe}${set('n', '(call $epoll)')}${$('add', n, R, IN | RDHUP)}
      ${fork(`${put(W, 'x')}`)}${close(W)}${$('due', n, -1)}${$('show', R)}${$('wait', '(local.get $pid)', 0)}${$('due', n, -1)}`)
    expect(out.replaceAll(' ', '')).toBe(`4:${IN | HUP};x04:${HUP};`)
  })

  it('has the errors of the other side without being asked for them', async () => {
    const out = await prints(`${pipe}${set('n', '(call $epoll)')}${$('add', n, W, 0)}${$('due', n, 0)}${close(R)}${$('due', n, -1)}`)
    expect(out.replaceAll(' ', '')).toBe(`;5:${ERR};`)
  })

  it('sees through another epoll, and not in a circle', async () => {
    const out = await prints(`${pipe}${set('n', '(call $epoll)')}${set('m', '(call $epoll)')}${$('add', n, R, IN)}${$('add', m, n, IN)}
      ${num($('ctl', n, ADD, m, IN))}${num($('ctl', n, ADD, n, IN))}${$('due', m, 0)}${fork(put(W, 'x'))}${$('due', m, -1)}`)
    expect(out.replaceAll(' ', '')).toBe(`${LOOP}${INVAL};6:${IN};`)
  })

  it('watches counters and signals', async () => {
    const out = await prints(`${drop($('catch', bit(TERM), 0, 0, 0))}${set('m', $('counter', 0, 0))}${set('s', $('signalfd', bit(TERM), 0))}${set('n', '(call $epoll)')}
      ${$('add', n, m, IN | OUT)}${$('add', n, s, IN)}${$('due', n, 0)}${num($('up', m, 1))}${$('due', n, 0)}${$('down', m)}
      ${fork(drop($('kill', 1, TERM)))}${num($('ctl', n, DELETE, m, 0))}${$('due', n, -1)}${num($('get', s))}`)
    expect(out.replaceAll(' ', '')).toBe(`4:${OUT};04:${IN | OUT};105:${IN};128`)
  })

  it('is one for a process and its child, and lasts as long as one of them has it', async () => {
    const out = await prints(`${pipe}${set('n', '(call $epoll)')}${fork(`${$('add', n, R, IN)}${put(W, 'x')}`)}${$('wait', '(local.get $pid)', 0)}${$('due', n, 0)}`)
    expect(out.replaceAll(' ', '')).toBe(`04:${IN};`)
  })

  it('forgets a descriptor when nobody has it any more', async () => {
    const out = await prints(`${pipe}${put(W, 'x')}${set('n', '(call $epoll)')}${$('add', n, R, IN)}${drop($('dup2', R, 20, 0))}${close(R)}${$('due', n, 0)}${close('(i32.const 20)')}${$('due', n, 0)}`)
    expect(out.replaceAll(' ', '')).toBe(`4:${IN};;`)
  })

  it('wakes one of those that wait with EPOLLEXCLUSIVE, and leaves none behind', async () => {
    const child = fork(`${$('due', n, -1)}${$('show', R)}`)
    const out = await prints(`${pipe}${set('n', '(call $epoll)')}${$('add', n, R, IN | EXCLUSIVE | ET)}${child}${child}${put(W, 'a')}${$('wait', -1, 0)}${put(W, 'b')}${$('wait', -1, 0)}`)
    expect(out.replaceAll(' ', '')).toBe(`4:${IN};a04:${IN};b0`)
  })

  it('refuses what Linux refuses', async () => {
    const out = await prints(`${pipe}${set('n', '(call $epoll)')}${$('add', n, R, IN)}
      ${num($('ctl', n, ADD, R, IN))}${num($('ctl', n, MODIFY, W, IN))}${num($('ctl', n, DELETE, W, 0))}${num($('ctl', n, ADD, 99, IN))}${num($('ctl', 99, ADD, R, IN))}
      ${num($('ctl', R, ADD, W, IN))}${num($('ctl', n, 9, R, IN))}${num($('ctl', n, ADD, 3, IN))}
      ${num($('epoll_wait', n, 4096, 0, '(i64.const 0)', 16))}${num($('epoll_wait', R, 4096, 1, '(i64.const 0)', 16))}${num($('epoll_open', 4, 16))}`)
    expect(out).toBe([EXIST, NOENT, NOENT, BADF, BADF, INVAL, INVAL, PERM, INVAL, INVAL, INVAL].map(rc => `${rc} `).join(''))
  })

  it('hears of who connects', async () => {
    expect((await prints(`${drop($('sock_open', 1, 1, 40))}${drop(`(call $sock_bind ${R} 'l')`)}${drop($('sock_listen', R, 4))}${set('n', '(call $epoll)')}${$('add', n, R, IN)}${$('due', n, 0)}
      ${fork(`${drop($('sock_open', 1, 1, 44))}${num(`(call $sock_connect ${W} 'l')`)}`)}${$('due', n, -1)}`)).replaceAll(' ', '')).toBe(`;04:${IN};`)
  })

  it('hears of datagrams', async () => {
    expect((await prints(`${drop($('sock_pair', 2, 40))}${set('n', '(call $epoll)')}${$('add', n, R, IN | OUT | ET)}${$('due', n, 0)}${fork(put(W, 'd'))}${$('due', n, -1)}${$('show', R)}${$('due', n, 0)}`)).replaceAll(' ', ''))
      .toBe(`4:${OUT};4:${IN | OUT};d;`)
  })

  it('hears of terminals', async () => {
    expect((await prints(`${set('m', "(call $open '/dev/ptmx' (i32.const 0))")}${set('s', "(call $open '/dev/pts/0' (i32.const 0))")}${set('n', '(call $epoll)')}${$('add', n, m, IN)}${$('add', n, s, IN)}
      ${$('due', n, 0)}${put(m, 'l')}${$('due', n, 0)}${put(m, '\n')}${$('due', n, 0)}`)).replaceAll(' ', '')).toBe(`;4:${IN};5:${IN}4:${IN};`)
  })

  it('goes to another process through a socket', async () => {
    const out = await prints(`${pipe}${drop($('sock_pair', 1, 60))}${set('n', '(call $epoll)')}${$('add', n, R, IN)}
      ${fork(`${close(n)}(i32.store (i32.const 72) (i32.const 1)) ${drop($('sock_recv_fds', '(i32.load (i32.const 64))', 80, 1, 0, 84, 88, 92, 1, 96))}${$('due', '(i32.load (i32.const 92))', -1)}`)}
      (i32.store (i32.const 68) ${n}) (drop (call $sock_send_fds (i32.load (i32.const 60)) 'e' (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 68) (i32.const 1) (i32.const 96)))
      ${close(n)}${put(W, 'x')}${$('wait', '(local.get $pid)', 0)}`)
    expect(out.replaceAll(' ', '')).toBe(`4:${IN};0`)
  })

  it('is interrupted by a signal that a program catches, and not where something is due', async () => {
    const out = await prints(`${drop($('catch', bit(TERM), 0, 0, 0))}${pipe}${set('n', '(call $epoll)')}${$('add', n, R, IN)}
      ${fork(drop($('kill', 1, TERM)))}${$('due', n, -1)}${put(W, 'x')}${$('due', n, -1)}`)
    expect(out.replaceAll(' ', '')).toBe(`E${INTR}4:${IN};`)
  })
})

describe('what comes from outside', () => {
  it('reaches a job that waits for its terminal, on another device too', async () => {
    const step = await job(program(`${set('n', '(call $epoll)')}${$('add', n, '(i32.const 0)', IN)}${$('due', n, -1)}${$('show', 0)}`))
    for (const cold of [false, true]) {
      const first = await step({ tty: { cols: 80, rows: 24 } }, cold)
      expect(first).toMatchObject({ status: 'suspended', waitReason: 'stdin' })
      const last = await step({ checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'stdin', data: 'hi\n' }] }, cold)
      expect(last).toMatchObject({ status: 'exited', exitCode: 0, stdout: `hi\r\n0 :${IN} ; hi\r\n` })
    }
  })

  it('is the time that a job waits for, and not before', async () => {
    const waits = program(`${pipe}${set('n', '(call $epoll)')}${$('add', n, R, IN)}${$('due', n, 20)}`)
    expect(await oneShot(waits)).toMatchObject({ exitCode: 0, stdout: '; ' })
    const step = await job(waits)
    for (const cold of [false, true]) {
      const first = await step({}, cold), early = await step({ checkpointRoot: first.checkpointRoot! }, cold, { elapsedMs: 10 })
      for (const output of [first, early]) expect(output).toMatchObject({ status: 'suspended', stdout: '' })
      expect(await step({ checkpointRoot: early.checkpointRoot! }, cold, { elapsedMs: 21 })).toMatchObject({ status: 'exited', exitCode: 0, stdout: '; ' })
    }
  })

  it('is what a file gives, which epoll does not take', async () => {
    expect(await oneShot(program(`(call $file '/tmp/f')${set('n', '(call $epoll)')}
      ${set('m', "(call $open '/tmp/f' (i32.const 0))")}${num($('ctl', n, ADD, m, IN))}`))).toMatchObject({ exitCode: 0, stdout: `${PERM} ` })
  })
})

it('leaves the calls out of a run for a proof', async () => {
  await expect(proves(num($('epoll_open', 0, 16)))).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:epoll_open')
})

it('is refused where a checkpoint has entries of an epoll that is none, or watches what is not there', async () => {
  const step = await job(program(`${pipe}${set('n', '(call $epoll)')}${$('add', n, R, IN)}${$('due', n, -1)}`))
  const first = await step({}), node = (await step.cas.get(parseCasRef(first.checkpointRoot!), 'public'))!, text = decodeUtf8(node.bytes)
  const resumed = async (from: RegExp, to: string) => {
    expect(text).toMatch(from)
    return step({ checkpointRoot: casRef(await step.cas.put(utf8(text.replace(from, to)), node.links, 'public')) }, true)
  }
  expect(await resumed(/$/u, '')).toMatchObject({ status: 'suspended' })
  // Its number, its text, and nothing where an epoll is open
  for (const [from, to] of [[/(?<="epolls":"[^"]*)e \d+ /u, 'e 77 '], [/(?<="epolls":")/u, 'x'], [/"epolls":"[^"]*",?/u, '']] as const) expect(await resumed(from, to)).toEqual({ rejected: 'wasi:invalid_checkpoint' })
})
