// The system on which the committed WASM programs are built. Their hashes are names that logs go by, so there is one build of each.
// Cargo puts the machine's own kind into the name of every crate that has a build script, and the compiler orders functions by these names:
// the same source gives the same functions in another order on another kind of machine.
import process from 'node:process'

export const BUILT_ON = 'linux-x64'
export const HERE = `${process.platform}-${process.arch}`
export const builtHere = HERE === BUILT_ON
export const NOT_TO_COMMIT = `Built on ${HERE}: good for trying out here. The bytes to commit are built on ${BUILT_ON}.`
