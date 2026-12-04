import { describe, expect, it } from 'vitest'
import { authorityCommandId, authorityDevices, authorityEpochChain, authorityGrant, endorseAuthority, initialAuthorityState,
  normalizeAuthorityCommand, normalizeNativeAuthorityPolicy, type AuthorityCommand, type AuthorityDeviceGrant, type AuthorityState } from './native-authority.js'

const source='ab'.repeat(32),a='11'.repeat(1952),b='22'.repeat(1952),c='33'.repeat(1952),device='44'.repeat(1952)
const grant:AuthorityDeviceGrant={nonce:'11'.repeat(16),publicKey:device,wrapKey:'55'.repeat(1184),capabilities:['member'],audiences:'any',outbox:[{channel:'messages',sources:'self',destinations:'any'}]}
const initial=()=>initialAuthorityState({format:'chronolog-authority/v1',controllers:[a,b],threshold:2})
const issue:AuthorityCommand={action:'issue',epoch:'root',grant}
const generation=authorityCommandId(source,issue)
function quorum(state:AuthorityState,command:AuthorityCommand,keys=[a,b]):AuthorityState {
  for(const key of keys) {const result=endorseAuthority(state,source,key,command);expect(result.accepted).toBe(true);state=result.state}
  return state
}

describe('closed native authority semantics',()=>{
  it('counts distinct controllers and reuses a device grant across independently selected audiences',()=>{
    let state=initial()
    expect(endorseAuthority(state,source,device,issue).accepted).toBe(false)
    state=endorseAuthority(state,source,a,issue).state
    expect(authorityGrant(state,generation)).toBe(null)
    expect(endorseAuthority(state,source,a,issue).code).toBe('authority:duplicate_endorsement')
    state=endorseAuthority(state,source,b,issue).state
    expect(authorityGrant(state,generation)).toEqual(grant)
    for(const target of ['ab'.repeat(32),'cd'.repeat(32)])expect(authorityDevices(state,source,device,target)).toEqual([{generation,...grant}])
    expect(authorityDevices(state,source,c,source)).toEqual([])
    const restricted:AuthorityCommand={...issue,grant:{...grant,nonce:'22'.repeat(16),audiences:[source]}}
    state=quorum(state,restricted)
    expect(authorityDevices(state,source,device,'cd'.repeat(32))).toHaveLength(1)
    expect(authorityDevices(state,source,device,source)).toHaveLength(2)
  })

  it('revokes an established generation without permanently banning later enrollment',()=>{
    const removedBeforeIssue=quorum(quorum(initial(),{action:'revoke',epoch:'root',generation}),issue)
    expect(authorityGrant(removedBeforeIssue,generation)).toBe(null)
    let state=quorum(initial(),issue)
    state=quorum(state,{action:'revoke',epoch:'root',generation})
    expect(authorityGrant(state,generation)).toBe(null)
    const regrant:AuthorityCommand={...issue,grant:{...grant,nonce:'22'.repeat(16)}}
    state=quorum(state,regrant)
    expect(authorityGrant(state,authorityCommandId(source,regrant))).toEqual(regrant.grant)
  })

  it('rotates controllers with explicit carry and fails closed on competing quorum successors',()=>{
    let state=quorum(initial(),issue)
    const rotate:AuthorityCommand={action:'rotate',epoch:'root',nonce:'22'.repeat(16),policy:{controllers:[b,c],threshold:2},carry:[generation]}
    state=quorum(state,rotate)
    const epoch=authorityCommandId(source,rotate)
    expect(authorityEpochChain(state)).toEqual(['root',epoch])
    expect(authorityGrant(state,generation)).toEqual(grant)
    const fresh:AuthorityCommand={...issue,epoch,grant:{...grant,nonce:'33'.repeat(16)}}
    expect(endorseAuthority(state,source,a,fresh).accepted).toBe(false)
    state=quorum(state,fresh,[b,c])
    expect(authorityGrant(state,authorityCommandId(source,fresh))).toEqual(fresh.grant)
    const lateOld:AuthorityCommand={...issue,grant:{...grant,nonce:'44'.repeat(16)}}
    expect(endorseAuthority(state,source,a,lateOld).code).toBe('authority:inactive_epoch')
    expect(authorityGrant(state,authorityCommandId(source,lateOld))).toBe(null)
    expect(endorseAuthority(state,source,a,{action:'revoke',epoch:'root',generation:authorityCommandId(source,fresh)}).code).toBe('authority:inactive_epoch')
    expect(endorseAuthority(state,source,a,{action:'retire-key',epoch:'root',publicKey:device} as unknown as AuthorityCommand).code).toBe('authority:invalid')
    const fork:AuthorityCommand={...rotate,nonce:'55'.repeat(16),policy:{controllers:[a],threshold:1}}
    state=quorum(state,fork)
    expect(authorityEpochChain(state)).toBe(null)
    expect(authorityDevices(state,source,device,source)).toEqual([])
  })

  it('does not complete pending endorsements after rotation or carry unknown and revoked grants',()=>{
    let state=endorseAuthority(initial(),source,a,issue).state
    const rotate:AuthorityCommand={action:'rotate',epoch:'root',nonce:'22'.repeat(16),policy:{controllers:[b,c],threshold:2},carry:[]}
    const carried=quorum(state,{...rotate,carry:[generation]})
    expect(authorityGrant(carried,generation)).toBe(null)
    state=quorum(state,rotate)
    expect(endorseAuthority(state,source,b,issue).code).toBe('authority:inactive_epoch')
    state=quorum(initial(),issue)
    state=quorum(state,{action:'revoke',epoch:'root',generation})
    state=quorum(state,{...rotate,carry:[generation]})
    expect(authorityEpochChain(state)).toHaveLength(2)
    expect(authorityGrant(state,generation)).toBe(null)
  })

  it('never rolls back governance because a carried grant is revoked and scopes early revocations to their epoch',()=>{
    const rotate:AuthorityCommand={action:'rotate',epoch:'root',nonce:'22'.repeat(16),policy:{controllers:[b,c],threshold:2},carry:[generation]}
    const epoch=authorityCommandId(source,rotate),replacement:AuthorityCommand={...issue,epoch,grant:{...grant,nonce:'33'.repeat(16)}}
    const replacementId=authorityCommandId(source,replacement)
    let state=quorum(initial(),{action:'revoke',epoch:'root',generation:replacementId})
    state=quorum(state,issue)
    state=quorum(state,{action:'revoke',epoch:'root',generation})
    state=quorum(state,rotate)
    state=quorum(state,replacement,[b,c])
    expect(authorityEpochChain(state)).toEqual(['root',epoch])
    expect(authorityGrant(state,generation)).toBe(null)
    expect(authorityGrant(state,replacementId)).toEqual(replacement.grant)
    expect(endorseAuthority(state,source,a,{...issue,grant:{...grant,nonce:'44'.repeat(16)}}).code).toBe('authority:inactive_epoch')
  })

  it('supports more than 64 rotations and rejects oversized and malformed commands deterministically',()=>{
    let state=initialAuthorityState({format:'chronolog-authority/v1',controllers:[a],threshold:1}),epoch='root'
    for(let i=0;i<70;i++) {
      const command:AuthorityCommand={action:'rotate',epoch,nonce:i.toString(16).padStart(32,'0'),policy:{controllers:[a],threshold:1},carry:[]}
      state=quorum(state,command,[a]);epoch=authorityCommandId(source,command)
    }
    expect(authorityEpochChain(state)).toHaveLength(71)
    const command:AuthorityCommand={action:'rotate',epoch,nonce:'00'.repeat(16),policy:{controllers:Array.from({length:16},(_,i)=>(i+1).toString(16).padStart(2,'0').repeat(1952)),threshold:1},carry:[]}
    expect(()=>normalizeAuthorityCommand(command)).toThrow('AUTHORITY_INVALID')
    expect(endorseAuthority(state,source,a,command).code).toBe('authority:invalid')
    expect(endorseAuthority(state,source,a,null as unknown as AuthorityCommand).code).toBe('authority:invalid')
  })

  it('binds immutable grant descriptors, source identities and exact schemas',()=>{
    expect(authorityCommandId('cd'.repeat(32),issue)).not.toBe(generation)
    expect(authorityCommandId(source,{...issue,grant:{...grant,wrapKey:'66'.repeat(1184)}})).not.toBe(generation)
    for(const raw of [
      {...issue,grant:{...grant,extra:true}},
      {...issue,grant:{...grant,capabilities:['member','member']}},
      {...issue,grant:{...grant,wrapKey:'22'.repeat(32)}},
      {...issue,grant:{...grant,outbox:[...grant.outbox,...grant.outbox]}},
    ])expect(()=>normalizeAuthorityCommand(raw)).toThrow('AUTHORITY_INVALID')
    expect(()=>normalizeNativeAuthorityPolicy({format:'chronolog-authority/v1',controllers:[a,a],threshold:2})).toThrow('AUTHORITY_INVALID')
    expect(()=>normalizeNativeAuthorityPolicy({format:'chronolog-authority/v1',controllers:[a,b],threshold:3})).toThrow('AUTHORITY_INVALID')
  })
})

it('quorum retirement covers every page key in a device group, including later issues and carried grants',()=>{
  const one:AuthorityCommand={...issue,grant:{...grant,device:c}};
  const two:AuthorityCommand={...issue,grant:{...grant,device:c,publicKey:b,nonce:'23'.repeat(16)}};
  let state=quorum(quorum(initial(),one),two);
  const ids=[one,two].map(command=>authorityCommandId(source,command));
  const retire:AuthorityCommand={action:'retireDevice',epoch:'root',device:c};
  expect(endorseAuthority(state,source,device,retire).accepted).toBe(false);
  state=endorseAuthority(state,source,a,retire).state;
  for(const id of ids)expect(authorityGrant(state,id)).not.toBe(null);
  state=endorseAuthority(state,source,b,retire).state;
  for(const id of ids)expect(authorityGrant(state,id)).toBe(null);
  const rotate:AuthorityCommand={action:'rotate',epoch:'root',nonce:'34'.repeat(16),policy:{controllers:[a,b],threshold:2},carry:ids.sort()};
  state=quorum(state,rotate);
  const later:AuthorityCommand={...one,epoch:authorityCommandId(source,rotate),grant:{...one.grant,nonce:'45'.repeat(16)}};
  state=quorum(state,later);
  expect(authorityGrant(state,authorityCommandId(source,later))).toBe(null);
  expect(normalizeAuthorityCommand(one)).toEqual(one);
  expect(()=>normalizeAuthorityCommand({...one,grant:{...one.grant,device:'invalid'}})).toThrow();
  expect(authorityCommandId(source,one)).not.toEqual(generation);
});

it('restores Home management and scopes linked grants to their parent and target', () => {
  const personal = initialAuthorityState({format:'chronolog-authority/v1',controllers:[a],threshold:1})
  const setup = {action:'setRecovery',epoch:'root',key:b,nonce:'aa'.repeat(16)} as const
  const enrolled = endorseAuthority(personal,source,a,setup).state
  const recover = {action:'recoverController',epoch:'root',enrollment:authorityCommandId(source,setup),publicKey:c,wrapKey:'22'.repeat(1184)} as const
  expect(endorseAuthority(enrolled,source,a,recover).accepted).toBe(false)
  const used = endorseAuthority(enrolled,source,b,recover)
  expect(used.accepted).toBe(true)
  const parent=authorityCommandId(source,recover)
  expect(used.state.epochs[parent]?.controllers).toEqual([a,c].sort())
  expect(used.state.recovery?.epoch).toBe(parent)
  expect(endorseAuthority(used.state,source,c,{action:'setRecovery',epoch:parent,key:null,nonce:'cc'.repeat(16)}).accepted).toBe(true)
  const link={action:'linkDevice',epoch:parent,parent,target:'aa'.repeat(32),publicKey:b,wrapKey:recover.wrapKey} as const
  expect(endorseAuthority(used.state,source,b,link).accepted).toBe(false)
  const linked=endorseAuthority(used.state,source,c,link)
  expect(linked.accepted).toBe(true)
  const id=authorityCommandId(source,link)
  expect(authorityGrant(linked.state,id)?.audiences).toEqual([link.target])
  expect(authorityGrant(endorseAuthority(linked.state,source,a,{action:'revoke',epoch:parent,generation:parent}).state,id)).toBeNull()
  expect(endorseAuthority(initial(),source,a,setup).accepted).toBe(false)
})
