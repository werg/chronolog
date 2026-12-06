import { spawn } from 'node:child_process'
import { decodeProtocolStep, encodeProtocolStep, PROTOCOL_ENGINE_MAX_BYTES,
  type ProtocolStepEngine, type ProtocolStepInput, type ProtocolStepOutput, type ProtocolEngineProfile } from './protocol-engine.js'

/** Framing only. The same synchronous step/effect machine runs in the native executable and WASM. */
export class NativeProtocolProcess implements ProtocolStepEngine {
  readonly #child: ReturnType<typeof spawn>
  readonly #timeoutMs: number
  #pending: { readonly id: number; readonly resolve: (value: ProtocolStepOutput) => void; readonly reject: (error: Error) => void; readonly timer: ReturnType<typeof setTimeout> } | null = null
  #buffer = ''
  #stderr = ''
  #failed: Error | null = null
  constructor(path: string, profile: ProtocolEngineProfile, timeoutMs = 30_000) {
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60_000) throw new Error('PROTOCOL_ENGINE_TIMEOUT_INVALID')
    this.#timeoutMs = timeoutMs
    this.#child = spawn(path, [profile], { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true })
    this.#child.stdout?.setEncoding('utf8'); this.#child.stderr?.setEncoding('utf8')
    this.#child.stderr?.on('data', (text: string) => { this.#stderr = (this.#stderr + text).slice(-4096) })
    this.#child.stdout?.on('data', (text: string) => {
      try { this.#receive(text) } catch (error) { this.#fail(error instanceof Error ? error : new Error(String(error))) }
    })
    this.#child.on('error', (error: Error) => this.#fail(error))
    this.#child.stdin?.on('error', (error: Error) => this.#fail(error))
    this.#child.on('exit', (code, signal) => this.#fail(new Error('PROTOCOL_ENGINE_EXIT:' + String(code ?? signal) + ':' + this.#stderr)))
  }
  #fail(error: Error): void {
    if (this.#failed !== null) return
    this.#failed = error
    const pending = this.#pending; this.#pending = null
    if (pending !== null) { clearTimeout(pending.timer); pending.reject(error) }
    this.#child.kill('SIGKILL')
  }
  #receive(text: string): void {
    if (this.#failed !== null) return
    this.#buffer += text
    if (this.#buffer.length > PROTOCOL_ENGINE_MAX_BYTES) throw new Error('PROTOCOL_ENGINE_WIRE_LIMIT')
    const newline = this.#buffer.indexOf('\n')
    if (newline < 0) return
    if (newline !== this.#buffer.length - 1) throw new Error('PROTOCOL_ENGINE_UNSOLICITED_OUTPUT')
    const pending = this.#pending
    if (pending === null) throw new Error('PROTOCOL_ENGINE_UNSOLICITED_OUTPUT')
    const result = decodeProtocolStep(new TextEncoder().encode(this.#buffer.slice(0, newline)))
    if (result.id !== pending.id) throw new Error('PROTOCOL_ENGINE_RESPONSE_CONTEXT')
    this.#buffer = ''; this.#pending = null; clearTimeout(pending.timer); pending.resolve(result)
  }
  step(input: ProtocolStepInput): Promise<ProtocolStepOutput> {
    if (this.#failed !== null) return Promise.reject(this.#failed)
    if (this.#pending !== null) return Promise.reject(new Error('PROTOCOL_ENGINE_CONCURRENT_STEP'))
    const bytes = encodeProtocolStep(input)
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => this.#fail(new Error('PROTOCOL_ENGINE_TIMEOUT')), this.#timeoutMs)
      this.#pending = { id: input.id, resolve, reject, timer }
      try { this.#child.stdin?.write(bytes); this.#child.stdin?.write('\n') }
      catch (error) { this.#fail(error instanceof Error ? error : new Error(String(error))) }
    })
  }
  close(): void { this.#fail(new Error('PROTOCOL_ENGINE_CLOSED')) }
}
