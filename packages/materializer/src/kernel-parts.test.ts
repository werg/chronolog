import { expect, it } from 'vitest'
import { decodeUtf8 } from '@chronolog/canonical'
import { FileViews } from './file-view.js'
import { KernelParts, SIDE, type ProcProcess, type Side } from './kernel-parts.js'

// The rules are tested in rust/kernel-parts; here, that each call says to the module what it means, and hears what comes back.

const eight = (n: number) => new Uint8Array(new BigUint64Array([BigInt(n)]).buffer)
const IN = 1, EDGE = 0x8000_0000, ADD = 1
const AGAIN = 6, BADF = 8, INVAL = 28, NOENT = 44, PERM = 63

it('counts', () => {
  const parts = new KernelParts()
  expect(parts.countWrite(new Uint8Array(0), eight(3))).toEqual(eight(3))
  expect(parts.countRead(eight(3), true, 8)).toEqual({ read: eight(1), held: eight(2) })
  expect(parts.countRead(eight(3), false, 8)).toEqual({ read: eight(3), held: new Uint8Array(0) })
  expect(parts.countRead(new Uint8Array(0), false, 8)).toBe(AGAIN)
  expect(parts.countWrite(eight(3), new Uint8Array(4))).toBe(INVAL)
  expect(parts.countReady(new Uint8Array(0))).toBe(4)
})

it('reads the signals of a signalfd', () => {
  const read = new KernelParts().signalsRead([{ signal: 15 }, { signal: 10, code: -6, pid: 7, uid: 1000 }], 1 << 9 | 1 << 14, 0, 300)
  if (typeof read === 'number') throw new Error(String(read))
  const words = new Int32Array(read.records.buffer)
  expect([read.taken, read.records.length, words[0], words[2], words[3], words[4], words[32]]).toEqual([[1, 0], 256, 10, -6, 7, 1000, 15])
})

it('waits at an epoll, and goes on from its text', () => {
  let parts = new KernelParts()
  let rang = { came: 0, room: 0, shut: 0 }
  const side = (description: number): Side => description === 9 ? { kind: SIDE.reader, filled: true, rang } : { kind: SIDE.counter, room: true, rang }
  expect([parts.ring(), parts.epolls()]).toEqual([0, '0\n'])
  expect([parts.epollOpen(1), parts.epollOpen(2)]).toEqual([0, 0])
  expect(parts.epollCtl(1, ADD, 5, 9, true, IN | EDGE, 0xffff_fffe, 7)).toBe(0)
  expect(parts.epollCtl(2, ADD, 5, 1, true, IN, 0, 0)).toBe(0)
  expect(parts.epollCtl(1, ADD, 6, 10, false, IN, 0, 0)).toBe(PERM)
  expect(parts.epollCtl(1, ADD, 6, undefined, true, IN, 0, 0)).toBe(BADF)
  expect([parts.epollLooked(2), parts.watched()]).toEqual([2, [1, 9]])
  expect(parts.epollReady(2, side)).toBe(0x41)
  expect(parts.woken(9, IN, [2])).toEqual({ epolls: [2], looked: 2 })
  expect([...new Uint32Array(parts.epollWait(1, 8, side).buffer)]).toEqual([IN, 0, 0xffff_fffe, 7])
  const text = parts.epolls()
  parts = new KernelParts()
  expect([parts.readEpolls(`${text}x`), parts.readEpolls(text), parts.epolls()]).toEqual([false, true, text])
  expect(parts.epollWait(1, 8, side)).toHaveLength(0)
  rang = { ...rang, came: parts.ring() }
  expect(parts.epollWait(1, 8, side)).toHaveLength(16)
  expect([parts.gone(9), parts.epollLooked(1)]).toEqual([1, 0])
})

it('lists the mounts of a file view', () => {
  const view = new FileViews().whole().next([{ at: '/', keep: 0 }, { at: '/a b', from: '/mnt/x', readOnly: true }, { at: '/tmp', place: 'tmpfs1' }])
  if (typeof view === 'number') throw new Error(String(view))
  expect(decodeUtf8(new KernelParts().procMounts('7/mountinfo', [...view.mounts(), { at: '/proc', path: 'proc', readOnly: false }]))).toBe([
    '1 0 0:1 / / rw - chronolog chronolog rw', '2 1 0:1 /mnt/x /a\\040b ro - chronolog chronolog rw', '3 1 0:3 / /tmp rw - tmpfs tmpfs rw', '4 1 0:2 / /proc rw - proc proc rw', '',
  ].join('\n'))
})

it('says what is in /proc', () => {
  const parts = new KernelParts()
  const text = (bytes: Uint8Array) => decodeUtf8(bytes)
  expect(parts.procWalk('7/task/8/fd/3/x')).toMatchObject({ kind: 'link', what: 'descriptor', pid: 7, thread: 8, number: 3, rest: 'x' })
  expect(parts.procWalk('self/status')).toMatchObject({ kind: 'link', what: 'self', rest: 'status' })
  expect(parts.procWalk('net/tcp')).toBe(NOENT)
  expect(parts.procNames('7/fd', [2, 0])).toEqual([['link', '0'], ['link', '2']])
  const p: ProcProcess = {
    pids: [7], tids: [7], groups: [7], sessions: [7], parent: 1, terminal: [0, 7], state: 'R', threads: 1, comm: 'ä', memory: 131_072, most: 131_072, shared: 0, limit: 4_294_967_296, page: 65_536,
    ran: 10_000_000, children: 0, began: 0, own: 0n, pending: 1n << 63n, blocked: 0n, ignored: 0n, caught: 0n, umask: 0o22, uid: 0, gid: 0, files: 1024, exit: 0,
  }
  expect(text(parts.procProcess('7/stat', p))).toMatch(/^7 \(ä\) R 1 7 7 34816 7 0 0 0 0 0 1 0 0 0 20 0 1 0 0 131072 2 4294967296 /u)
  expect(text(parts.procProcess('7/status', p))).toContain('ShdPnd:\t8000000000000000\n')
  expect(text(parts.procList('7/cmdline', ['a', '', 'b c']))).toBe('a\0\0b c\0')
  expect(text(parts.procDescriptor('7/fdinfo/4', { position: 0, read: true, write: true, cloexec: true, mount: 1, inode: 5, more: { counter: 18n, semaphore: true, id: 2 } })))
    .toBe(`pos:\t0\nflags:\t02000002\nmnt_id:\t1\nino:\t5\neventfd-count: ${'12'.padStart(16)}\neventfd-id: 2\neventfd-semaphore: 1\n`)
  expect(text(parts.procMounts('7/mounts', [{ at: '/', path: '/', readOnly: false }, { at: '/t', path: 'tmpfs1', readOnly: true }]))).toBe('chronolog / chronolog rw 0 0\ntmpfs /t tmpfs ro 0 0\n')
  expect(text(parts.procMaps('7/maps', 65_536, 65_536, []))).toBe('00000000-00010000 rw-p 00000000 00:00 0 \n')
  expect(text(parts.procIds('7/uid_map', [[0, 1000, 1]]))).toBe('         0       1000          1\n')
  expect([text(parts.procSetgroups('7/setgroups', false)), text(parts.procCgroup('7/cgroup'))]).toEqual(['deny\n', '0::/\n'])
  expect([parts.procNameless('pipe', 9), parts.procNameless('mnt', 4)]).toEqual(['pipe:[9]', 'mnt:[4]'])
  const job = {
    now: 2e9, busy: 1e9, began: 5, memory: 2 ** 32, used: 65_536, made: 3, last: 3, running: 1, threads: 2, system: 'Linux', host: 'h', release: '1.0.0', version: 'v', machine: 'wasm32',
    bootId: '00112233445566778899aabbccddeeff', limits: { files: 1, pipe: 2, pid: 3, backlog: 4, inotifyQueue: 5, inotifyInstances: 6, inotifyWatches: 7 },
  }
  expect(text(parts.procJob('uptime', job))).toBe('2.00 1.00\n')
  expect(text(parts.procJob('sys/kernel/random/boot_id', job))).toBe('00112233-4455-6677-8899-aabbccddeeff\n')
  expect(text(parts.procJob('sys/fs/inotify/max_user_watches', job))).toBe('7\n')
})

// The runtime asks the parts how an eventfd stands while it says how the descriptions of a wait stand
it('reports every description that is due when saying how one stands asks the parts', () => {
  const parts = new KernelParts(), rang = { came: 0, room: 0, shut: 0 }
  const side = (description: number): Side => description === 3 ? { kind: SIDE.reader, filled: true, closed: true, rang }
    : { kind: SIDE.counter, filled: parts.countReady(eight(1)) % 2 === 1, rang }
  expect(parts.epollOpen(5)).toBe(0)
  expect(parts.epollCtl(5, ADD, 4, 6, true, IN, 6, 0)).toBe(0)
  expect(parts.epollCtl(5, ADD, 0, 3, true, IN, 3, 0)).toBe(0)
  const due = parts.epollWait(5, 8, side), words = new Uint32Array(due.buffer, due.byteOffset, due.byteLength / 4)
  expect([...words]).toEqual([IN, 0, 6, 0, IN | 0x10, 0, 3, 0])
})
