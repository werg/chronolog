import type { ContentAddressedStore } from '@chronolog/records'
import { runNanodaKernelWasi } from './lean.js'

export const VERIFIED_LEDGER_TS = `
//@ requires Number.isSafeInteger(state) && state >= 0
//@ ensures res.ok => res.state >= 0
export const ledger = {
  reduce(state, tx) {
    const d = Number.isSafeInteger(tx.payload?.delta) ? tx.payload.delta : 0;
    if (state + d < 0) return { ok: false, code: 'overdraft' };
    return { ok: true, state: state + d };
  }
};
`

// Discover policy only from a trusted fixture, before making any substitutions.
export async function ledgerPolicy(
  cas: ContentAddressedStore, leanExportBytes: Uint8Array,
  name = 'Chronolog.Verified.ledger.noOverdraft', partition: 'public' | 'private' = 'public',
) {
  const { verdict } = await runNanodaKernelWasi({ environment: 'trusted', cas, leanExportBytes, requiredTheorems: [name], partition })
  const propositionHash = verdict.theoremTypeDigests?.[name]
  if (!verdict.ok || !verdict.envHash || !propositionHash) throw new Error(verdict.reason ?? 'Missing fixture commitments')
  return {
    requiredTheorems: [{ name, propositionHash }],
    expectedEnvHash: verdict.envHash,
    axioms: verdict.axioms,
  }
}
