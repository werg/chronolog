// `dup2` with the flag 2, by which the C library's `dup` takes a free descriptor (docs/WASI_PROCESSES.md): the same in a one-shot run, in one step of a job
// and in many, and on a device that has only the checkpoint. That a proof says the same is the shared case `posix-dup-free`.
import { afterEach, expect, it } from 'vitest'
import { $, drop, num, prints } from './wasi-job-test-fixture.js'
import { clearWarmContinuationInstances } from './wasi-proc-v3-quantum.js'

afterEach(() => { clearWarmContinuationInstances() })

const BADF = 8, EXIST = 20, INVAL = 28, ONLY_FREE = 2, CLOEXEC = 0x80000
const FUNCTIONS = '(import "wasi_ext" "fd_flags" (func $fd_flags (param i32 i32 i32) (result i32)))'
const says = (...calls: string[]): Promise<string> => prints(calls.join(' '), 100, undefined, '', FUNCTIONS)
const dup = (from: number, to: number, flags = ONLY_FREE) => num($('dup2', from, to, flags))

it('takes a free number and leaves a taken one as it is', async () => {
  // Were 9 replaced, by standard input, the write would be refused
  expect(await says(dup(1, 9), dup(0, 9), dup(9, 9), num($('put', 9, "'x'")))).toBe(`0 ${EXIST} ${EXIST} x0 `)
  // A pipe's end is as much in the way as a file
  expect(await says($('num', $('pipe', 16, 0)), dup(1, 4), num($('put', 5, "'x'")), $('show', 4))).toBe(`0 ${EXIST} 0 x`)
  expect(await says(dup(1, 9), drop($('close', 9)), dup(1, 9))).toBe('0 0 ')
})

it('refuses what dup2 refuses, and the number of the root directory', async () => {
  expect(await says(dup(77, 9), dup(1, 1024), dup(1, 9, 4), dup(1, 3), drop($('close', 3)), dup(1, 3))).toBe(`${BADF} ${BADF} ${INVAL} ${EXIST} ${EXIST} `)
})

it('goes with the flag that closes the copy with another program', async () => {
  const closes = (fd: number) => `${drop($('fd_flags', fd, -1, 48))}${num('(i32.load (i32.const 48))')}`
  expect(await says(dup(1, 9, ONLY_FREE | CLOEXEC), closes(9), dup(1, 10), closes(10))).toBe('0 1 0 0 ')
})
