import { PROTOCOL_EFFECT_COMPLETION, type ProtocolEffectKind, type ProtocolStepEngine, type ProtocolStepInput } from './protocol-engine.js'

/** Internal effect runner. No effect is answered until its durable/verification handler resolves. */
export class ProtocolStepController {
  readonly #engine: ProtocolStepEngine
  readonly #effect: (kind: ProtocolEffectKind, value: unknown) => Promise<unknown>
  #id = 0
  #active = false
  #closed = false
  constructor(engine: ProtocolStepEngine, effect: (kind: ProtocolEffectKind, value: unknown) => Promise<unknown>) { this.#engine = engine; this.#effect = effect }
  async command<T>(method: string, params: unknown = {}): Promise<T> {
    if (this.#active || this.#closed) throw new Error('CONSENSUS_STEP_BUSY_OR_CLOSED')
    this.#active = true
    const id = ++this.#id
    if (!Number.isSafeInteger(id)) throw new Error('CONSENSUS_STEP_EXHAUSTED')
    try {
      let input: ProtocolStepInput = { id, method, params }, previous = 0
      for (let steps = 0; steps < 65_536; steps++) {
        const output = await this.#engine.step(input)
        if (output.id !== id) throw new Error('CONSENSUS_STEP_CONTEXT')
        if ('error' in output) throw new Error('CONSENSUS_CORE:' + output.error)
        if ('result' in output) return output.result as T
        if (!Number.isSafeInteger(output.effect) || output.effect <= previous) throw new Error('CONSENSUS_EFFECT_SEQUENCE')
        previous = output.effect
        const kind = (Object.keys(PROTOCOL_EFFECT_COMPLETION) as ProtocolEffectKind[]).find(name => Object.hasOwn(output, name))
        if (kind === undefined) throw new Error('CONSENSUS_EFFECT_UNKNOWN')
        const completion = await this.#effect(kind, output[kind])
        input = { id, effect: output.effect, [PROTOCOL_EFFECT_COMPLETION[kind]]: completion }
      }
      throw new Error('CONSENSUS_EFFECT_BUDGET')
    } catch (error) { this.close(); throw error }
    finally { this.#active = false }
  }
  close(): void { this.#closed = true; this.#engine.close() }
}
