/**
 * The build of a program that calls `fork` (docs/WASI_PROCESSES.md, "Fork"). Wasm has no way to
 * copy a running call stack, so Asyncify adds code that saves the frames between `_start` and the
 * call into the program's own memory and restores them from it. A copy of that memory and of the
 * globals is then a copy of the process, which is what `wasi-proc-v3` makes. The result is an
 * ordinary program: it is stored, named and metered like any other, and a host needs no compiler
 * to run it. Pinned to the Binaryen the resumable compiler uses, which loads on first use.
 */
import { ADMITTED_WASM_FEATURES, WASI_EXT_IMPORT_MODULE } from './wasm-instrumentation.js'
import { importsFork, isDynamicMain } from './wasm-dynamic-linking.js'
import { lowerWasmExceptions } from './wasm-exception-lowering.js'

/** Prefix of the exports the build adds for the program's mutable globals, which a fork copies. */
export const WASM_FORK_GLOBAL_PREFIX = '__chronolog_fork_global_'

const reject = (reason: string): never => { throw new Error(`WASM_FORK_UNSUPPORTED:${reason}`) }

/** Whether `bytes` is a program that imports `wasi_ext.fork`, so that it needs this build. */
export { importsFork }

/**
 * Build a program that imports `wasi_ext.fork` so that the call can copy it. Its exceptions are
 * lowered first, since Asyncify cannot stop inside a handler. A dynamically linked program and one
 * whose tables or segments change while it runs have state a fork would not copy, and are refused.
 */
export async function compileWasmFork(source: Uint8Array): Promise<Uint8Array> {
  if (!importsFork(source)) reject('no_fork_import')
  if (isDynamicMain(source)) reject('dynamic_main')
  const { default: binaryen } = await import('binaryen')
  const module = binaryen.readBinary(lowerWasmExceptions(source))
  const saved = {
    optimize: binaryen.getOptimizeLevel(), shrink: binaryen.getShrinkLevel(), debug: binaryen.getDebugInfo(),
    imports: binaryen.getPassArgument('asyncify-imports'),
  }
  try {
    // Binaryen's own types do not list all of them
    const known: Readonly<Record<string, number | string | undefined>> = binaryen.Features
    module.setFeatures(ADMITTED_WASM_FEATURES.reduce((all, name) => all | Number(known[name] ?? reject(`feature_${name}`)), 0))
    for (let i = 0; i < module.getNumExports(); i++) {
      const { name } = binaryen.getExportInfo(module.getExportByIndex(i))
      if (name.startsWith('asyncify_') || name.startsWith(WASM_FORK_GLOBAL_PREFIX)) reject('already_built')
    }
    binaryen.setDebugInfo(false)
    // Above level 0 Asyncify merges the temporaries it adds, which keeps frames small; the
    // cleanup after it removes what is left of them.
    binaryen.setOptimizeLevel(2)
    binaryen.setShrinkLevel(1)
    binaryen.setPassArgument('asyncify-imports', `${WASI_EXT_IMPORT_MODULE}.fork`)
    module.runPasses(['asyncify'])
    module.optimize()
    for (let i = 0; i < module.getNumGlobals(); i++) {
      const global = binaryen.getGlobalInfo(module.getGlobalByIndex(i))
      if (global.mutable) module.addGlobalExport(global.name, `${WASM_FORK_GLOBAL_PREFIX}${i}`)
    }
    if (!module.validate()) reject('transform_invalid')
    const bytes = new Uint8Array(module.emitBinary())
    // State outside the memory and the globals, which a copy would not have.
    const text = module.emitText()
    for (const op of ['table.set', 'table.grow', 'table.fill', 'table.copy', 'table.init', 'memory.init', 'data.drop', 'elem.drop']) {
      if (text.includes(`(${op} `)) reject(op.replace('.', '_'))
    }
    return bytes
  } finally {
    module.dispose()
    binaryen.setOptimizeLevel(saved.optimize)
    binaryen.setShrinkLevel(saved.shrink)
    binaryen.setDebugInfo(saved.debug)
    binaryen.setPassArgument('asyncify-imports', saved.imports)
  }
}
