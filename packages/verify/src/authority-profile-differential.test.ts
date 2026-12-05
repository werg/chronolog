import {expect,it} from 'vitest'
import fc from 'fast-check'
import {checkedInputSchema, validateInput} from '../../authority/src/input-schema.js'
import {
  AUTHORITY_CONTEXT, AUTHORITY_COMMAND_SCHEMA, AUTHORITY_INTERPRETATION_REF, DEFAULT_RUNTIME_MANIFEST,
  authorityPolicyOf, assertValidReducersConfig,
  authorityCommandId, authorityGrant, deriveAuthorityContext, type AuthorityCommand,
  type AuthorityInterpretationFact, type JsonValue, type AuthorityPolicy,
} from '@chronolog/protocol'
import {ContentAddressedStore,MemoryBytesStore} from '@chronolog/records'
import {QuickJsSandbox,seedStandardModules} from '@chronolog/materializer'
import {createLogGenesis} from '../../peer-session/src/genesis.js'

const source='ab'.repeat(32),a='11'.repeat(1952),b='22'.repeat(1952)
const hash=(n:number)=>n.toString(16).padStart(64,'0')
const policy:AuthorityPolicy={format:'chronolog-authority/v1',controllers:[a,b],threshold:2}
const issue:AuthorityCommand={action:'issue',epoch:'root',grant:{nonce:'11'.repeat(16),publicKey:a,wrapKey:'55'.repeat(1184),capabilities:['member'],audiences:'any',outbox:[]}}
const fact=(n:number,request:number,intent:number,author=a,command:AuthorityCommand=issue):AuthorityInterpretationFact & {authorTimestampMs:string}=>({
  id:hash(n),logId:source,author,requestKey:hash(request),intent:hash(intent),authorTimestampMs:String(n),
  visibility:'public',updates:[{topic:'$authority',input:{command:'endorse',arguments:{command}}}],
})
const publicFacts=[
  {...fact(1,1,1),updates:[{topic:'$admission',input:{action:'setMode',mode:'open'}}]},
  fact(2,1,2),fact(3,3,3,b),fact(4,4,4),fact(5,3,3,b),
  fact(6,6,6,a,{action:'revoke',epoch:'root',generation:authorityCommandId(source,issue)}),
]
const privateFacts=[{...fact(7,7,7),visibility:'encrypted'},{...fact(8,8,8),logId:'cd'.repeat(32)}]

it('checks the actual pinned interpreter against the shared model across shuffled complete cuts and private holdings',async()=>{
  const cas=new ContentAddressedStore({store:new MemoryBytesStore()})
  await seedStandardModules(cas)
  const sandbox=new QuickJsSandbox()
  const run=async(facts:typeof publicFacts,knowledge:readonly string[]=[])=>{
    const result=await sandbox.invoke({
      moduleSpecifier:AUTHORITY_INTERPRETATION_REF,exportName:'authorityChronological',method:'derive',
      imports:{},builtins:DEFAULT_RUNTIME_MANIFEST.builtins,logId:source,config:{authority:policy} as unknown as JsonValue,
      state:null,payload:{facts,views:{[AUTHORITY_CONTEXT]:{forged:true},explicit:7},observations:{values:{},knowledge:{authority:knowledge}}} as unknown as JsonValue,
      topics:{},executionState:null,publicOnly:false,cas,casPartition:'public',readOnly:true,maxFuel:5_000_000,maxMemoryBytes:64*1024*1024,
    })
    expect(result.ok).toBe(true)
    if(!result.ok)throw Error(result.code)
    return result.value as {commands:string[];context:Record<string,JsonValue>;requirements?:string[]}
  }
  try{
    const expected=deriveAuthorityContext({source,policy,facts:publicFacts,commands:publicFacts.map(f=>f.id)})
    expect(expected.outcomes[hash(2)]).toEqual({accepted:false,code:'operation_conflict'})
    expect(expected.outcomes[hash(5)]).toEqual(expected.outcomes[hash(3)])
    expect(expected.view.votes[authorityCommandId(source,issue)]).toEqual([a,b])
    expect(authorityGrant(expected.view,authorityCommandId(source,issue))).toEqual(issue.grant)
    expect(expected.view.coverage).toEqual(publicFacts.map(f=>f.id))
    expect(expected.contributors).not.toContain(hash(1))
    expect(expected.contributors).toContain(hash(2))
    await fc.assert(fc.asyncProperty(fc.shuffledSubarray([...publicFacts,...privateFacts],{minLength:8,maxLength:8}),async facts=>{
      const result=await run(facts)
      expect(result.commands).toEqual([...publicFacts,...privateFacts].map(f=>f.id))
      expect(result.context[AUTHORITY_CONTEXT]).toEqual(expected)
      expect(result.context.explicit).toBe(7)
      expect(result.requirements).toBeUndefined()
    }),{numRuns:12,seed:8307})
    const missing=hash(100),result=await run(publicFacts,[...expected.view.coverage,missing])
    expect(result.requirements).toEqual([missing])
    expect(result.context[AUTHORITY_CONTEXT]).toMatchObject({view:{available:false}})
  }finally{sandbox.dispose()}
})

it('publishes the same complete endorsement schema enforced inside pinned execution',()=>{
  const schema=checkedInputSchema(AUTHORITY_COMMAND_SCHEMA)
  expect(validateInput(schema,issue).ok).toBe(true)
  expect(validateInput(schema,{...issue,extra:true}).ok).toBe(false)
  expect(validateInput(schema,{...issue,grant:{...issue.grant,wrapKey:'wrong'}}).ok).toBe(false)
  expect(validateInput(schema,{action:'revoke',epoch:'root',generation:hash(1)}).ok).toBe(true)
})

it('qualifies the complete standard authority binding, policy, interpretation and immutable seal', async () => {
  const {genesis} = await createLogGenesis({creator:{publicKey:a},privateLog:false,authority:policy})
  expect(authorityPolicyOf(genesis)).toEqual(policy)
  const reducers=assertValidReducersConfig(genesis.initialTopics.$reducers),binding=reducers.topics.$authority!
  const topic=(changes:Record<string,JsonValue>)=>({...genesis,initialTopics:{...genesis.initialTopics,
    $reducers:{...reducers,topics:{...reducers.topics,$authority:{...binding,...changes}}} as unknown as JsonValue}})
  for(const changed of [topic({module:'cas:sha256-'+hash(900)}),topic({closedImports:false}),topic({config:{policy:{...policy,threshold:1}}}),
    {...genesis,interpretation:{...genesis.interpretation!,export:'chronological'}},
    {...genesis,initialTopics:{...genesis.initialTopics,$seals:{reducers:{$authority:false}}}}])
    expect(()=>authorityPolicyOf(changed)).toThrow('AUTHORITY_PROFILE_INVALID')
  const ordinary=await createLogGenesis({creator:{publicKey:a},privateLog:false})
  expect(authorityPolicyOf(ordinary.genesis)).toBeUndefined()
})
