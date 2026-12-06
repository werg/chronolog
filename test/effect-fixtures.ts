import { normalizeJsonValue } from '../packages/protocol/src/index.js'
import { MemoryBytesStore } from '../packages/records/src/index.js'
import { createApplicationSession } from '../packages/peer-session/src/runtime.js'
import { openApplicationDevice } from '../packages/peer-session/src/device.js'
import { createLogGenesis, type CreateLogGenesisOptions } from '../packages/peer-session/src/genesis.js'
import { effectReleaseProgram } from '../packages/peer-session/src/effects-program.js'
import { createSessionEffects } from '../packages/peer-session/src/effect-release.js'
import { effectPayloadDigest, type EffectIntention } from '../packages/protocol/src/effect-values.js'
import { signSettlementStatement } from '../packages/authority/src/settlement.js'
import type { ApplicationSession } from '../packages/peer-session/src/session.js'

export const PAYMENT_SOURCE = `import { defineReducer } from 'chronolog/reducer';
export default defineReducer({ initialState: {}, commands: {
  put: { input: {type:'object',properties:{amount:{type:'integer'},memo:{type:'string'}},required:['amount','memo']},
    run(state,args,tx,ctx) { const intention = {id:ctx.effectId('payment'),topic:'payment',payload:args};
      return {state:{...state,[intention.id]:intention},events:[{slot:'payment',topic:'payment',payload:args}]}; } },
  revise: { input: {type:'object',properties:{effectId:{type:'string'},amount:{type:'integer'}},required:['effectId','amount']},
    run(state,args) { const old = state[args.effectId]; return {state:{...state,[args.effectId]:{...old,payload:{...old.payload,amount:args.amount}}}}; } },
}, queries: { intention: { input: {type:'object',properties:{effectId:{type:'string'}},required:['effectId']},
  run(state,input) { return state[input.effectId] ?? null; } } } });`

export async function effectOwner(options: { readonly consensus?: boolean; readonly privateLog?: boolean; readonly onLog?: boolean; readonly fuel?: CreateLogGenesisOptions['fuel'];
  readonly interpretation?: CreateLogGenesisOptions['interpretation']; readonly imports?: Readonly<Record<string, string>> } = {}) {
  const store = new MemoryBytesStore(), device = await openApplicationDevice({ store, create: true })
  const program = effectReleaseProgram({ format: 'chronolog-effect-program/v1', source: { topic: 'payment', query: 'intention' },
    capability: 'administrator', destinations: ['ledger', 'other'] })
  const created = await createLogGenesis({ creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey,
    reader: true, writer: true, administrator: true }, privateLog: options.privateLog ?? false,
    ...(options.consensus === false ? {} : { consensus: { partition: 'log' as const, members: [device.identity.publicKey], threshold: 1 } }),
    ...(options.interpretation === undefined ? {} : { interpretation: options.interpretation }),
    ...(options.onLog === false ? {} : { executionEnvironment: 'on-log' as const }), fuel: options.fuel ?? 'trusted', imports: { 'app/payment': PAYMENT_SOURCE, ...program.imports, ...options.imports },
    topics: { payment: { module: 'app/payment' }, ...program.topics }, seals: program.seals })
  const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes,
    ...(created.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, created.epoch0Key]]) }) })
  const effects = createSessionEffects(session)
  const settle = async (throughMs: number) => {
    const prepared = await session.admission.prepareSettlement({ throughMs })
    if (prepared.kind !== 'prepared') throw new Error(JSON.stringify(prepared))
    const signature = await signSettlementStatement(prepared.statement, device.identity.privateKey)
    await session.admission.submitEvidence([{ kind: 'settlement', payload: normalizeJsonValue(prepared.statement),
      data: { commit: { signatures: [signature] }, readiness: null } }])
    return prepared.statement
  }
  return { session, effects, device, store, created, settle,
    close: async () => { await session.close(); await device.close() } }
}
export async function payment(session: ApplicationSession, amount = 17, time = 10n): Promise<EffectIntention> {
  const operation = await session.command('payment:put', { amount, memo: 'invoice \ud83d\udcb6' }, { authorTimestampMs: time })
  if ((await operation.materialized()).outcome !== 'accepted') throw new Error('PAYMENT_FIXTURE_REJECTED')
  const event = session.readEvents({ topics: ['payment'] }).events.at(-1)!
  return { id: event.id, topic: event.topic, payload: event.payload }
}
export async function effectFixture(options: Parameters<typeof effectOwner>[0] = {}) {
  const f = await effectOwner(options), projection = await payment(f.session)
  const operation = await f.effects.request({ effectId: projection.id, destination: 'ledger', payloadDigest: effectPayloadDigest(projection.payload) }, { authorTimestampMs: 20n })
  if ((await operation.materialized()).outcome !== 'accepted') throw new Error('RELEASE_FIXTURE_REJECTED')
  await f.settle(20)
  const result = await f.effects.release(projection.id)
  if (result.kind !== 'released') throw new Error(JSON.stringify(result))
  return { ...f, projection, operation, release: result.release, owner: f.effects.owner }
}
