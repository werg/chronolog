import { bytesToHex } from '@chronolog/canonical'
import type { LogGenesis } from '@chronolog/protocol'
import type { ContentAddressedStore } from '@chronolog/records'
import { TopicKernel, compareInputOrder, type KernelOperationInput } from './kernel.js'
import { MissingDependencyError, type QuickJsSandboxOptions } from './quickjs-sandbox.js'

/**
 * A valid computation is not permission to flood a foreign log with outsider-signed histories.
 * This profile requires every contributor to be a source member at a replayed canonical prefix.
 * Former members' rejects and backdates remain evidence. Open sources remain sybil-open.
 */
export async function verifyObservationContributors(options:{
  readonly genesis:LogGenesis
  readonly cas:ContentAddressedStore
  readonly inputs:readonly KernelOperationInput[]
  readonly sandboxOptions?:QuickJsSandboxOptions
}) {
  const pending=new Set(options.inputs.map(op=>bytesToHex(op.core.author)))
  const kernel=new TopicKernel({genesis:options.genesis,cas:options.cas,...options.sandboxOptions,blindHostMode:options.genesis.privateLog})
  const check=async()=>{
    const reducers=kernel.topic('$reducers') as {topics?:Record<string,unknown>} | null
    // The kernel's absence-of-admission policy is open, including at genesis.
    if (!reducers?.topics?.$admission) {pending.clear();return}

    for (const actor of pending) {
      const value=await kernel.query('$admission',{kind:'can',capability:'member',actor},undefined,undefined,{consensus:true})
      if(value===true)pending.delete(actor)
    }
  }
  try {
    await check()
    const inputs=[...options.inputs].sort(compareInputOrder),prefix:KernelOperationInput[]=[]
    for(const input of inputs){
      if(!pending.size)return
      prefix.push(input)
      const result=await kernel.materialize(prefix)
      if(result.stuck)throw new Error('REPLAY_REDUCER_STUCK')
      if(result.pendingDependencies.length)throw new MissingDependencyError(result.pendingDependencies[0]!.split('/').at(-1)!)
      await check()
    }
    if(pending.size)throw new Error('OBSERVATION_CONTRIBUTOR_NOT_ADMITTED')
  } finally {kernel.dispose()}
}
