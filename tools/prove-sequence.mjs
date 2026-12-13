#!/usr/bin/env node
/** Bounded local Linux proving. Checkpoints survive interruption; never run two local jobs. */
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdir, readFile } from 'node:fs/promises'
import { fileURLToPath, URL } from 'node:url'
import { setInterval, clearInterval, setTimeout, clearTimeout } from 'node:timers'
import process from 'node:process'
import console from 'node:console'

const [stage, ...args] = process.argv.slice(2)
if (process.platform !== 'linux' || !['authenticate', 'project', 'external', 'page-authenticate', 'page-project'].includes(stage) || args.length !== 4) {
  throw new Error('Usage (Linux with systemd user scopes): node tools/prove-sequence.mjs authenticate|project|external|page-authenticate|page-project <witness.json> <receipt> <journal> <checkpoint-directory>')
}
const segmentPo2 = Number(process.env.CHRONOLOG_SEGMENT_PO2 ?? 20)
if (!Number.isInteger(segmentPo2) || segmentPo2 < 16 || segmentPo2 > 20) throw new Error('CHRONOLOG_SEGMENT_PO2 must be an integer from 16 through 20')
const root = fileURLToPath(new URL('../', import.meta.url))
const dir = `${root}proofs/sequence/artifacts`
await mkdir(dir, { recursive: true, mode: 0o700 })
const available = async () => {
  const match = /^MemAvailable:\s+(\d+) kB$/mu.exec(await readFile('/proc/meminfo', 'utf8'))
  if (!match) throw new Error('Cannot determine available memory')
  return Number(match[1]) * 1024
}
const defaultMemoryGiB = segmentPo2 <= 19 ? 8 : 12
const memoryGiB=Number(process.env.CHRONOLOG_PROVER_MEMORY_GIB??defaultMemoryGiB)
const threads=Number(process.env.CHRONOLOG_PROVER_THREADS??4)
if(!Number.isInteger(memoryGiB) || memoryGiB<2 || memoryGiB>defaultMemoryGiB)throw new Error(`CHRONOLOG_PROVER_MEMORY_GIB must be 2 through ${defaultMemoryGiB}; a smaller cap can exhaust memory, but cannot endanger other processes`)
if(!Number.isInteger(threads) || threads<1 || threads>4)throw new Error('CHRONOLOG_PROVER_THREADS must be 1 through 4')
const requiredGiB = memoryGiB + 4
if (await available() < requiredGiB * 1024 ** 3) throw new Error(`Proving needs at least ${requiredGiB} GiB available for this ${memoryGiB} GiB memory cap; no work started`)
// flock is released automatically even after a crash. systemd owns the memory/CPU caps.
const scope = `chronolog-sequence-${randomUUID()}.scope`
const child = spawn('flock', ['--nonblock', `${dir}/local-prover.lock`,
  'systemd-run', '--user', '--scope', '--quiet', '--unit', scope, '-p', `MemoryMax=${memoryGiB}G`, '-p', 'MemorySwapMax=0', '-p', `CPUQuota=${threads*100}%`,
  'nice', '-n', '10', `${dir}/${stage}-prover`, ...args], {
  cwd: process.cwd(), env: { ...process.env, RAYON_NUM_THREADS: String(threads), CHRONOLOG_SEGMENT_PO2: String(segmentPo2) }, stdio: 'inherit', detached: true,
})
let forced = false, killTimer
const killScope = signal => {
  const command = spawn('systemctl', ['--user', 'kill', '--kill-whom=all', `--signal=${signal}`, scope], { stdio: 'ignore' })
  command.once('error', () => { /* The process-group signal remains a fallback. */ })
  try { process.kill(-child.pid, signal) } catch { /* Already exited. */ }
}
const stop = () => {
  if (forced || child.pid === undefined) return
  forced = true
  killScope('SIGTERM')
  killTimer = setTimeout(() => killScope('SIGKILL'), 5000)
}
let checking = false
const monitor = setInterval(async () => {
  if (checking) return
  checking = true
  try {
    if (await available() < 4 * 1024 ** 3) {
      console.error('Stopping this proof to preserve host memory; resume from its verified checkpoint.')
      stop()
    }
  } catch (error) { console.error(String(error)); stop() }
  finally { checking = false }
}, 2000)
process.once('SIGINT', stop); process.once('SIGTERM', stop)
const result = await new Promise(resolve => {
  child.once('error', error => { console.error(String(error)); resolve(1) })
  child.once('exit', code => resolve(code ?? 1))
})
clearInterval(monitor)
// Keep escalation alive even if flock exits before one of the prover's children.
if (!forced && killTimer !== undefined) clearTimeout(killTimer)
process.exitCode = forced ? 1 : result
