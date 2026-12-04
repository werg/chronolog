import {readFile} from 'node:fs/promises'
import {resolve} from 'node:path'
import {expect,it} from 'vitest'
import {runTlaCheck} from './tla.js'

async function model(){
  const root=resolve(import.meta.dirname,'../../..')
  const [source,config]=await Promise.all([
    readFile(resolve(root,'specs/tla/BridgeExposureClosure.tla'),'utf8'),
    readFile(resolve(root,'specs/tla/BridgeExposureClosure.cfg'),'utf8'),
  ])
  return {source,config,maxStates:100_000,maxDepth:32}
}
it('exhaustively checks bridge/device exposure debt across all bounded key-chain breaks and rollback orders',async()=>{
  const result=await runTlaCheck(await model())
  expect(result.verdict,result.reason??undefined).toBe('proved')
  expect(result.distinctStates).toBeGreaterThan(100)
})
it('refutes recording only the directly delivered key: revoke then rollback loses ancestor debt',async()=>{
  const input=await model()
  const source=input.source.replace("notices' = [notices EXCEPT ![r] = @ \\cup Reach(current)]","notices' = [notices EXCEPT ![r] = @ \\cup {current}]")
  expect(source).not.toBe(input.source)
  const result=await runTlaCheck({...input,source})
  expect(result.verdict).toBe('refuted')
  expect(result.violationName).toBe('KnownKeyRequiresRotation')
})
it('refutes labeling every older key as exposed across a legitimate chain break',async()=>{
  const input=await model()
  const source=input.source.replace("notices' = [notices EXCEPT ![r] = @ \\cup Reach(current)]","notices' = [notices EXCEPT ![r] = @ \\cup (0..current)]")
  expect(source).not.toBe(input.source)
  const result=await runTlaCheck({...input,source})
  expect(result.verdict).toBe('refuted')
  expect(result.violationName).toBe('NoInventedExposure')
})
