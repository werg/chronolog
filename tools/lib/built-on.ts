// The system on which the committed WASM programs are built. Their hashes are names that logs go by, so there is one build of each.
// Cargo puts the machine's own kind into the name of every crate that has a build script, and the compiler orders functions by these names:
// the same source gives the same functions in another order on another kind of machine.
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import process from 'node:process'

export const BUILT_ON = 'linux-x64'
export const HERE = `${process.platform}-${process.arch}`
export const builtHere = HERE === BUILT_ON
/**
 * For Cargo: the same bytes in any folder, also of a program with crates from outside its workspace, whose absolute path Cargo would put into their names.
 * What was built in another way isn't taken over: `target` is a name for a target directory of its own.
 */
export function anyFolder(root: string): { readonly env: NodeJS.ProcessEnv; readonly target: string } {
  if (process.platform === 'win32') return { env: {}, target: 'here' }
  const wrapper = join(root, 'proofs/wasm-native/seal/rustc.sh')
  return { env: { RUSTC_WRAPPER: wrapper }, target: createHash('sha256').update(readFileSync(wrapper)).digest('hex').slice(0, 12) }
}
export const NOT_TO_COMMIT = `Built on ${HERE}: good for trying out here. The bytes to commit are built on ${BUILT_ON}.`
