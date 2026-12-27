// Build proofs/wasm-native/checker: the import-free wasm32 checker of our own proofs of WebAssembly (docs/WASM_NATIVE_PROOFS.md), its metered form, `zk`
// (proofs/system/zk), by which a program in the OS asks for that check, and their pins (packages/materializer/src/wasm-native-checker-artifact.ts).
//
//   node tools/build-wasm-native-checker.ts     on x86-64 Linux: another host makes other bytes
import { spawnSync } from 'node:child_process'
import { copyFile, mkdir } from 'node:fs/promises'
import { fileURLToPath, URL } from 'node:url'
import process from 'node:process'

const root = fileURLToPath(new URL('../', import.meta.url))
const crate = `${root}proofs/wasm-native/checker`
const artifactsDir = `${root}proofs/wasi/artifacts`
const run = (command: string, args: readonly string[], cwd: string, env: NodeJS.ProcessEnv = process.env): void => {
  if (spawnSync(command, [...args], { cwd, env, stdio: 'inherit' }).status !== 0) throw new Error(`the build of the Wasm-native checker failed: ${command} ${args.join(' ')}`)
}

// In that folder rust-toolchain.toml says which compiler. A folder of its own for what is built: Cargo doesn't see that the wrapper was told something else, and would take a crate from another build
run(process.env.CHRONOLOG_PROOF_CARGO ?? 'cargo', ['build', '-j4', '--locked', '--release', '--lib', '--target', 'wasm32-unknown-unknown', '--target-dir', 'target/pinned'], crate, {
  ...process.env,
  RUSTC_WRAPPER: `${root}proofs/wasi/scripts/rustc-reproducible.sh`,
  // Or a crate's name in the binary would have the path of this checkout in it
  CHRONOLOG_EVERY_CRATE: '1',
  RUSTFLAGS: `--cfg getrandom_backend="custom" -C link-arg=--max-memory=${96 * 1024 * 1024}`,
})
run(process.env.CHRONOLOG_PROOF_CARGO ?? 'cargo', ['+1.98.1', 'build', '-j4', '--locked', '--release', '-p', 'chronolog-zk', '--target', 'wasm32-wasip1', '--target-dir', 'target/pinned'], `${root}proofs/system`, {
  ...process.env, RUSTC_WRAPPER: `${root}proofs/wasi/scripts/rustc-reproducible.sh`, CHRONOLOG_EVERY_CRATE: '1',
})
await mkdir(artifactsDir, { recursive: true })
await copyFile(`${crate}/target/pinned/wasm32-unknown-unknown/release/chronolog_wasm_native_checker.wasm`, `${artifactsDir}/wasm-native-checker.wasm`)
await copyFile(`${root}proofs/system/target/pinned/wasm32-wasip1/release/zk.wasm`, `${root}packages/materializer/assets/wasi-process-zk.wasm`)
run(process.execPath, ['--import', 'tsx', 'tools/pin-wasm-native-checker.ts'], root)
