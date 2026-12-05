import { ObservationInputsRequiredError } from './observation-errors.js'
import type { ApplicationChange } from './session-types.js'
import type { ObservationPacket, ObservationVerificationStep } from './observations.js'
import type {ObservationTransfer} from './observation-transfers.js'
import type {SessionCasNode} from './session-model.js'

/** A transport-independent bridge: either endpoint may be a browser, worker or native owner. */
export function followObservation(options: {
  readonly source: {
    readonly observations: {
      prepareExport(name:string,target:string):Promise<ObservationPacket>
      readNodes(hashes:readonly string[]):Promise<readonly SessionCasNode[]>
      releasePrepared(transfer:ObservationTransfer):Promise<boolean>
    }
    onChange(listener: (change: ApplicationChange) => void): () => void
  }
  readonly target: {
    readonly logId: string
    readonly observations: {
      receiveStep(packet:ObservationPacket,options?:{readonly verification?:string|undefined}):Promise<ObservationVerificationStep>
      cancelVerification(token:string):Promise<boolean>
    }
  }
  readonly exportName: string
  readonly onError?: (error: unknown) => void
}) {
  let stopped = false, dirty = false, running: Promise<void> | null = null
  let retry: ReturnType<typeof setTimeout> | undefined, delay = 250
  const sync = (): Promise<void> => {
    if (stopped) return Promise.resolve()
    dirty = true
    clearTimeout(retry)
    if (running !== null) return running
    running = Promise.resolve().then(async () => {
      while (dirty && !stopped) {
        dirty = false
        const packet=await options.source.observations.prepareExport(options.exportName,options.target.logId)
        let chunk=packet,verification:string|undefined
        try{
          while(!stopped){
            const step=await options.target.observations.receiveStep(chunk,{verification})
            if(step.status==='requires-inputs')throw new ObservationInputsRequiredError(step)
            verification=step.verification
            if(step.status==='verified')break
            chunk={...packet,casNodes:step.missing.length?await options.source.observations.readNodes(step.missing):[]}
            await new Promise<void>(resolve=>setTimeout(resolve,0))
          }
        }finally{
          try{if(verification!==undefined)await options.target.observations.cancelVerification(verification)}
          finally{if(packet.transfer!==undefined)await options.source.observations.releasePrepared(packet.transfer)}
        }
        delay = 250
      }
    }).catch(error => {
      if (!stopped && !(error instanceof ObservationInputsRequiredError)) {
        dirty = true
        retry = setTimeout(() => { void sync().catch(next => options.onError?.(next)) }, delay)
        delay = Math.min(30000, delay * 2)
      }
      throw error
    }).finally(() => { running = null })
    return running
  }
  const unsubscribe = options.source.onChange(() => { void sync().catch(error => options.onError?.(error)) })
  const ready = sync()
  // The caller can await ready; attaching a handler also avoids unhandled initial failures.
  void ready.catch(error => options.onError?.(error))
  return { ready, sync, close: async () => { stopped = true; clearTimeout(retry); unsubscribe();await running?.catch(()=>{}) } }
}
