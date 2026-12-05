/** The producer must supply an expanded signed input cut; fetching CAS cannot complete this certificate. */
export class ObservationInputsRequiredError extends Error {
  readonly code='OBSERVATION_INPUTS_REQUIRED' as const
  readonly source:string
  readonly factIds:readonly string[]
  constructor(input:{readonly source:string;readonly factIds:readonly string[]}) {
    super('OBSERVATION_INPUTS_REQUIRED:'+input.source+':'+input.factIds.join(','))
    this.name='ObservationInputsRequiredError';this.source=input.source;this.factIds=Object.freeze([...input.factIds])
  }
}
