/**
 * Jets a pool worker can build (`JetWorkerEntry`): each registers itself with an entry naming this
 * module, so a worker imports it and registers the same jet. Runs are counted on the thread that runs
 * them (`test.jet.invoke`; a worker's counters reach the session with its reply).
 */
import { perfCount } from '@chronolog/canonical'
import type { ChronologJet, ExecutionProfileId, JetRegistry } from '@chronolog/kernel'
import type { WasiProcV3JetInput, WasiProcV3Output } from '../../materializer/src/wasi-proc-v3.js'

export interface SpinJetOptions {
  /** Answer with a different stdout than the canonical run (an audit catches it). */
  readonly diverge?: boolean
  /** Leave out the worker entry: the jet's runs stay on the session thread. */
  readonly sessionOnly?: boolean
}

/** A `wasi-proc-v3` jet for `programHash`: the program through `runWithEngine` on a plain WebAssembly instance. */
export function registerSpinJet(registry: JetRegistry, programHash: string, options: SpinJetOptions = {}): ChronologJet {
  const jet: ChronologJet<WasiProcV3JetInput, undefined, unknown> = {
    jetId: 'spin-v3', version: '1', profileId: 'wasi-proc-v3' as ExecutionProfileId, programHash,
    ...(options.sessionOnly === true ? {} : { worker: { module: import.meta.url, export: 'registerSpinJet', args: [programHash, options], workerSafe: true } }),
    async invoke({ runWithEngine }) {
      perfCount('test.jet.invoke')
      const value = await runWithEngine((bytes, imports) => new WebAssembly.Instance(new WebAssembly.Module(bytes.slice()), imports))
      const output = value.output as unknown as WasiProcV3Output
      const answer = options.diverge === true ? { ...value, output: { ...value.output as object, stdout: 'diverged' } } : value
      return { value: answer, usage: output.usage, maxCallDepth: 0 }
    },
  }
  registry.register(jet)
  return jet as ChronologJet
}

/** A `riscv-linux-v1` machine jet a plain write never opens; `workerSafe` as given. */
export function registerIdleMachineJet(registry: JetRegistry, workerSafe: boolean): ChronologJet {
  const jet: ChronologJet = {
    jetId: 'riscv-test', version: '1', profileId: 'riscv-linux-v1' as ExecutionProfileId, programHash: 'ef'.repeat(32),
    worker: { module: import.meta.url, export: 'registerIdleMachineJet', args: [workerSafe], workerSafe },
    invoke: () => { throw new Error('never opened by this program') },
  }
  registry.register(jet)
  return jet
}
