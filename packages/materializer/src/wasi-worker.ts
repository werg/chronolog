import type { Worker } from 'node:worker_threads'
import type { WasiProcessOptions, WasiProcessResult } from './wasi-cas-runner.js'
import { runWasiProcess } from './wasi-cas-runner.js'

const ISOLATED_WORKER_CODE = `
const { parentPort, workerData } = require('node:worker_threads');
(async () => {
  try {
    const mod = await WebAssembly.compile(workerData.wasmBytes);
    const stdin = new Uint8Array(workerData.stdin || []);
    let stdinOff = 0;
    const stdout = [];
    const stderr = [];
    let mem = null;
    const dv = () => new DataView(mem.buffer);
    const u8 = () => new Uint8Array(mem.buffer);
    const timeNs = BigInt(Math.trunc(workerData.authorTimestampMs || 0)) * 1000000n;
    class WasiExit extends Error { constructor(code) { super('EXIT'); this.code = code; } }
    const imports = {
      wasi_snapshot_preview1: {
        args_sizes_get: (a, b) => { dv().setUint32(a, 0, true); dv().setUint32(b, 0, true); return 0; },
        args_get: () => 0,
        environ_sizes_get: (a, b) => { dv().setUint32(a, 0, true); dv().setUint32(b, 0, true); return 0; },
        environ_get: () => 0,
        clock_time_get: (_id, _p, ptr) => { dv().setBigUint64(ptr, timeNs, true); return 0; },
        clock_res_get: (_id, ptr) => { dv().setBigUint64(ptr, 1000000n, true); return 0; },
        random_get: (ptr, len) => { u8().fill(0, ptr, ptr + len); return 0; },
        proc_exit: (code) => { throw new WasiExit(code); },
        fd_prestat_get: () => 8,
        fd_prestat_dir_name: () => 8,
        fd_fdstat_get: () => 0,
        fd_close: () => 0,
        fd_read: (fd, iovsPtr, iovsLen, nreadPtr) => {
          if (fd !== 0) return 8;
          const d = dv(); const b = u8();
          let total = 0;
          for (let i = 0; i < iovsLen; i++) {
            const ptr = d.getUint32(iovsPtr + i * 8, true);
            const len = d.getUint32(iovsPtr + i * 8 + 4, true);
            const take = Math.min(len, Math.max(0, stdin.length - stdinOff));
            if (take > 0) { b.set(stdin.subarray(stdinOff, stdinOff + take), ptr); stdinOff += take; total += take; }
          }
          d.setUint32(nreadPtr, total, true);
          return 0;
        },
        fd_write: (fd, iovsPtr, iovsLen, nwrittenPtr) => {
          if (fd !== 1 && fd !== 2) return 8;
          const d = dv(); const b = u8();
          let total = 0;
          for (let i = 0; i < iovsLen; i++) {
            const ptr = d.getUint32(iovsPtr + i * 8, true);
            const len = d.getUint32(iovsPtr + i * 8 + 4, true);
            const slice = b.slice(ptr, ptr + len);
            if (fd === 1) stdout.push(slice); else stderr.push(slice);
            total += len;
          }
          d.setUint32(nwrittenPtr, total, true);
          return 0;
        },
      },
    };
    const inst = await WebAssembly.instantiate(mod, imports);
    mem = inst.exports.memory;
    let exitCode = 0;
    try { inst.exports._start(); } catch (e) {
      if (e instanceof WasiExit) exitCode = e.code; else throw e;
    }
    const concat = (arr) => {
      const n = arr.reduce((s, c) => s + c.byteLength, 0);
      const out = new Uint8Array(n); let o = 0;
      for (const c of arr) { out.set(c, o); o += c.byteLength; }
      return out;
    };
    parentPort.postMessage({ ok: true, exitCode, stdout: concat(stdout), stderr: concat(stderr) });
  } catch (err) {
    parentPort.postMessage({ ok: false, error: err && err.message ? err.message : String(err) });
  }
})();
`

/**
 * Execute an unmetered / cooperative `wasi-proc-v1` binary inside an interruptible Node
 * `worker_threads` Worker with a hard `worker.terminate()` wall-clock watchdog (`maxWallMs`).
 *
 * Guarantees that an infinite tight loop inside unmetered WASM (`metering: 'none' | 'cooperative'`)
 * is forcefully terminated without blocking or wedging the host event loop!
 * Falls back cleanly to in-process `runWasiProcess` when `metering: 'bytecode'` or CAS pages are used.
 */
export async function runWasiProcessIsolated(
  options: WasiProcessOptions & { readonly maxWallMs: number },
): Promise<WasiProcessResult> {
  if (
    options.sovereign === true ||
    options.metering === 'bytecode' ||
    options.cas !== undefined ||
    options.wasmBytes === undefined
  ) {
    return runWasiProcess(options)
  }

  let WorkerCtor: typeof Worker | null = null
  try {
    const wt = await import('node:worker_threads')
    WorkerCtor = wt.Worker
  } catch {
    return runWasiProcess(options)
  }

  return new Promise<WasiProcessResult>((resolve, reject) => {
    const worker = new WorkerCtor(ISOLATED_WORKER_CODE, {
      eval: true,
      workerData: {
        wasmBytes: options.wasmBytes,
        stdin: options.stdin ?? new Uint8Array(0),
        authorTimestampMs: options.authorTimestampMs,
      },
    })
    let settled = false
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      void worker.terminate()
      reject(new Error(`WASI_WATCHDOG_TIMEOUT:${options.maxWallMs}ms`))
    }, options.maxWallMs)

    worker.on('message', (msg: { ok: boolean; exitCode?: number; stdout?: Uint8Array; stderr?: Uint8Array; error?: string }) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      void worker.terminate()
      if (!msg.ok) {
        reject(new Error(msg.error ?? 'WASI_WORKER_FAILED'))
        return
      }
      resolve({
        exitCode: msg.exitCode ?? 0,
        stdout: msg.stdout ?? new Uint8Array(0),
        stderr: msg.stderr ?? new Uint8Array(0),
        files: {},
        committedPageRoots: {},
        usage: { wasmOps: 0, jsTicks: 0, sqlSteps: 0, pageReads: 0, pageWrites: 0, casBytes: (msg.stdout?.byteLength ?? 0), bytesHashed: 0, sigVerifies: 0 },
        viaJet: false,
      })
    })
    worker.on('error', err => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      reject(err)
    })
  })
}
