import { defineConfig, type Plugin } from 'vitest/config'

/**
 * `pnpm bench:check`'s counter checks that need vitest (fake timers, the in-memory WebRTC network):
 * `bench/checks/*.check.ts`. Deterministic counters gate them; wall times are reported only.
 *
 * `signatureTrace` instruments the ML-DSA-65 primitives for these runs only (the source is not
 * changed): every signature made through either signing path (`signMLDSA65` with a key handle,
 * `signMLDSA65Sync` with a seed; traced where each counts its signature) and every verification request, memo hits included, reaches
 * `globalThis.__chronologSigTrace` with its message, so `bench/checks/sig-trace.ts` can attribute
 * it to a call site and find signatures verified more than once.
 */
function signatureTrace(): Plugin {
  const verifyHead = 'export function verifyMLDSA65Sync(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {'
  return {
    name: 'chronolog-signature-trace',
    enforce: 'pre',
    transform(code, id) {
      if (!id.replace(/\\/gu, '/').endsWith('packages/protocol/src/primitives.ts')) return null
      // Both signing paths count each signature once, after it is made
      const signHandle = "finally { countMLDSA65('sign', message, start) }"
      const signSeed = "finally { tag = countMLDSA65('sign', message, start) }"
      const handleCount = code.split(signHandle).length - 1
      const seedCount = code.split(signSeed).length - 1
      if (handleCount !== 1 || seedCount !== 1 || !code.includes(verifyHead)) throw new Error('signatureTrace: primitives.ts changed shape; update vitest.bench.config.ts')
      const out = code
        .replace(signHandle, "finally { __traceSign(message); countMLDSA65('sign', message, start) }")
        .replace(signSeed, "finally { __traceSign(message); tag = countMLDSA65('sign', message, start) }")
        .replace(verifyHead, `${verifyHead}\n  const __t = (globalThis as { __chronologSigTrace?: { verify(p: Uint8Array, m: Uint8Array, s: Uint8Array): () => void } }).__chronologSigTrace?.verify(publicKey, message, signature)\n  try { return __verifyInner(publicKey, message, signature) } finally { __t?.() }\n}\nfunction __verifyInner(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {`)
      return `${out}\n;(globalThis as { __chronologSigTraceInstalled?: boolean }).__chronologSigTraceInstalled = true\nfunction __traceSign(message: Uint8Array): void {\n  (globalThis as { __chronologSigTrace?: { sign(m: Uint8Array): void } }).__chronologSigTrace?.sign(message)\n}\n`
    },
  }
}

export default defineConfig({
  plugins: [signatureTrace()],
  test: {
    allowOnly: false,
    // Temporary files of the run, its workers and the tools they start go with the run
    globalSetup: ['./tools/lib/vitest-owned-tmp.ts'],
    include: ['bench/checks/*.check.ts'],
    testTimeout: 600_000,
    hookTimeout: 120_000,
    fileParallelism: false,
  },
})
