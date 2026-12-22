#!/usr/bin/env node
// Verify-time benchmark of the zero-import wasm verifier in Node and in headless Chromium.
//
//   node wasm/bench.mjs <verifier.wasm> <proof> <digest-hex-file> [runs] [--chromium <playwright package.json>]
//
// Each run instantiates a fresh module instance, copies the envelope and the expected digest in,
// and times `verify` alone. A run with a flipped digest must return 0. Prints JSON per runtime.
/* global atob, performance, WebAssembly */
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import process from 'node:process'
import console from 'node:console'
import { Buffer } from 'node:buffer'

const args = process.argv.slice(2)
const chromiumAt = args.indexOf('--chromium')
const playwrightPkg = chromiumAt >= 0 ? args.splice(chromiumAt, 2)[1] : null
const [wasmPath, proofPath, digestPath, runsArg] = args
const runs = Number(runsArg ?? 5)
const wasm = readFileSync(wasmPath)
const proof = readFileSync(proofPath)
const digest = Buffer.from(readFileSync(digestPath, 'utf8').trim(), 'hex')

// Runs unchanged in Node and in the page.
function harness(wasmB64, proofB64, digestB64, runs) {
  const bytes = s => (typeof Buffer !== 'undefined' ? new Uint8Array(Buffer.from(s, 'base64')) : Uint8Array.from(atob(s), c => c.charCodeAt(0)))
  const w = bytes(wasmB64)
  const p = bytes(proofB64)
  const d = bytes(digestB64)
  let t = performance.now()
  const mod = new WebAssembly.Module(w)
  const compileMs = performance.now() - t
  const once = digest => {
    const e = /** @type {{ memory: WebAssembly.Memory, alloc: (n: number) => number, verify: (...args: number[]) => number, verified_count: () => number }} */ (/** @type {unknown} */ (new WebAssembly.Instance(mod, {}).exports))
    const pp = e.alloc(p.length)
    new Uint8Array(e.memory.buffer, pp, p.length).set(p)
    const dp = e.alloc(64)
    new Uint8Array(e.memory.buffer, dp, 64).set(digest)
    const t0 = performance.now()
    let result
    try {
      result = e.verify(pp, p.length, dp)
    } catch (err) {
      result = `trap: ${err}`
    }
    return { ms: performance.now() - t0, result, n: e.verified_count() }
  }
  const verifyMs = []
  let last
  for (let i = 0; i < runs; i++) {
    last = once(d)
    verifyMs.push(Math.round(last.ms))
  }
  const bad = d.slice()
  bad[0] ^= 1
  const rejected = once(bad)
  const sorted = [...verifyMs].sort((a, b) => a - b)
  return {
    compileMs: Math.round(compileMs),
    verifyMs,
    medianMs: sorted[Math.floor(sorted.length / 2)],
    result: /** @type {ReturnType<typeof once>} */ (last).result,
    n: /** @type {ReturnType<typeof once>} */ (last).n,
    wrongDigest: rejected.result,
  }
}

const b64 = [wasm, proof, digest].map(b => Buffer.from(b).toString('base64'))
console.log(JSON.stringify({ runtime: `node ${process.version}`, proofBytes: proof.length, wasmBytes: wasm.length, ...harness(...b64, runs) }))

if (playwrightPkg) {
  const { chromium } = createRequire(playwrightPkg)('playwright')
  const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', headless: true })
  try {
    const page = await browser.newPage()
    await page.goto('about:blank')
    const version = browser.version()
    const out = await page.evaluate(
      ([src, a, b, c, n]) => {
        const f = new Function(`return (${src})`)()
        return f(a, b, c, n)
      },
      [harness.toString(), ...b64, runs],
    )
    console.log(JSON.stringify({ runtime: `chrome ${version}`, proofBytes: proof.length, ...out }))
  } finally {
    await browser.close()
  }
}
