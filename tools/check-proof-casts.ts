/**
 * The core of the process proofs runs in guests whose `usize` has 32 bits, and its reference on machines where it has 64. A number of
 * 64 bits that a cast cuts off there makes a proof say something else than the runtime. So such numbers go through `fit`, which ends
 * the run without a proof, and this finds each one that doesn't: the compiler's own word for a build with 32 bits.
 */
import { spawnSync } from 'node:child_process'

const CUT = /^casting `[iu](?:64|128)` to `[iu]size` may truncate/u
interface Message { readonly message?: { readonly level: string; readonly message: string; readonly rendered: string; readonly spans: readonly { readonly file_name: string; readonly byte_start: number; readonly byte_end: number }[] } }

const found = new Map<string, string>()
for (const [folder, ...which] of [['proofs/system', '--workspace'], ['proofs/wasm-native/seal', '--workspace'], ['proofs/wasm-native/checker'], ['proofs/wasm-native', '--lib', '--no-default-features']] as const) {
  // Each crate anew, since cargo keeps what the last look at it said by other lints
  const run = spawnSync('cargo', ['clippy', '--locked', '--release', '--target', 'wasm32-unknown-unknown', '--message-format=json', ...which, '--', '-A', 'clippy::all', '-W', 'clippy::cast_possible_truncation'],
    // As the checker is built, and not for this machine's processor
    { cwd: folder, encoding: 'utf8', maxBuffer: 2 ** 30, env: { ...process.env, RUSTFLAGS: '--cfg getrandom_backend="custom"' } })
  if (run.status !== 0) throw new Error(`cargo clippy in ${folder}: ${run.stderr.slice(-4000)}`)
  for (const line of run.stdout.split('\n').filter(line => line.startsWith('{'))) {
    const { message } = JSON.parse(line) as Message
    if (message === undefined || !CUT.test(message.message)) continue
    const span = message.spans[0]!
    found.set(`${folder}/${span.file_name}:${span.byte_start}:${span.byte_end}`, message.rendered)
  }
}
if (process.argv.includes('--spans')) for (const at of found.keys()) console.log(at)
else for (const text of found.values()) console.log(text)
if (found.size > 0) { console.error(`${found.size} casts can cut a number off in a guest: take fit()`); process.exitCode = 1 }
else console.log('no cast to a size cuts a number off')
