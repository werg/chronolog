import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'

export interface NativeProtocolCallbacks {
  readonly persist: (request: unknown) => Promise<unknown>
  readonly validate?: (request: unknown) => Promise<unknown>
  readonly authenticate?: (request: unknown) => Promise<unknown>
  readonly validateCheckpoint?: (request: unknown) => Promise<unknown>
  readonly acceptCheckpoint?: (request: unknown) => Promise<unknown>
}
const MAX_LINE_BYTES = 16 * 1024 * 1024

interface Pending {
  readonly id: number
  readonly resolve: (value: unknown) => void
  readonly reject: (error: Error) => void
  readonly timer: ReturnType<typeof setTimeout>
}
/** Narrow duplex boundary: strict persistence acknowledgment precedes native dependent effects. */
export class NativeProtocolProcess {
  readonly #child: ChildProcessWithoutNullStreams
  readonly #callbacks: NativeProtocolCallbacks
  readonly #timeoutMs: number
  #pending: Pending | null = null
  #nextId = 0
  #buffer = ''
  #stderr = ''
  #failed: Error | null = null
  #processing = Promise.resolve()

  constructor(path: string, callbacks: NativeProtocolCallbacks, timeoutMs = 30_000) {
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60_000) throw new Error('NATIVE_PROTOCOL_TIMEOUT_INVALID')
    this.#callbacks = callbacks
    this.#timeoutMs = timeoutMs
    this.#child = spawn(path, [], { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true })
    this.#child.stdout.setEncoding('utf8')
    this.#child.stderr.setEncoding('utf8')
    this.#child.stderr.on('data', (text: string) => { this.#stderr = (this.#stderr + text).slice(-4096) })
    this.#child.stdout.on('data', (text: string) => this.#data(text))
    this.#child.on('error', (error: Error) => this.#fail(error))
    this.#child.stdin.on('error', (error: Error) => this.#fail(error))
    this.#child.on('exit', (code, signal) => this.#fail(new Error('NATIVE_PROTOCOL_EXIT:' + String(code ?? signal) + ':' + this.#stderr)))
  }
  #fail(error: Error): void {
    if (this.#failed !== null) return
    this.#failed = error
    const pending = this.#pending
    this.#pending = null
    if (pending !== null) { clearTimeout(pending.timer); pending.reject(error) }
    this.#child.kill('SIGKILL')
  }
  #data(text: string): void {
    if (this.#failed !== null) return
    this.#buffer += text
    if (Buffer.byteLength(this.#buffer, 'utf8') > MAX_LINE_BYTES) { this.#fail(new Error('NATIVE_PROTOCOL_WIRE_LIMIT')); return }
    let newline: number
    while ((newline = this.#buffer.indexOf('\n')) >= 0) {
      const line = this.#buffer.slice(0, newline)
      this.#buffer = this.#buffer.slice(newline + 1)
      this.#processing = this.#processing.then(() => this.#line(line)).catch((error: unknown) => this.#fail(error instanceof Error ? error : new Error(String(error))))
    }
  }
  async #line(line: string): Promise<void> {
    if (this.#failed !== null) return
    const value = JSON.parse(line) as Record<string, unknown>
    const pending = this.#pending
    if (pending === null || value.id !== pending.id) throw new Error('NATIVE_PROTOCOL_RESPONSE_CONTEXT')
    const callbacks = [['persist', 'persisted'], ['validate', 'validated'], ['authenticate', 'authenticated'], ['validateCheckpoint', 'validatedCheckpoint'], ['acceptCheckpoint', 'acceptedCheckpoint']] as const
    for (const [request, response] of callbacks) {
      if (!Object.hasOwn(value, request)) continue
      const callback = this.#callbacks[request]
      if (Object.keys(value).length !== 2 || callback === undefined) throw new Error('NATIVE_PROTOCOL_CALLBACK_FORMAT')
      const answer = await callback(value[request])
      // A timeout or ownership failure never sends a success acknowledgment after cancellation.
      if (this.#failed === null && this.#pending === pending) this.#write({ id: pending.id, [response]: answer })
      return
    }
    clearTimeout(pending.timer)
    this.#pending = null
    if (typeof value.error === 'string') {
      const error = new Error('NATIVE_PROTOCOL_CORE:' + value.error)
      pending.reject(error); this.#fail(error)
    }
    else if (Object.hasOwn(value, 'result')) pending.resolve(value.result)
    else { pending.reject(new Error('NATIVE_PROTOCOL_RESPONSE_FORMAT')); this.#fail(new Error('NATIVE_PROTOCOL_RESPONSE_FORMAT')) }
  }
  #write(value: unknown): void {
    const line = JSON.stringify(value) + '\n'
    if (Buffer.byteLength(line, 'utf8') > MAX_LINE_BYTES) throw new Error('NATIVE_PROTOCOL_WIRE_LIMIT')
    this.#child.stdin.write(line)
  }
  request<T>(method: string, params: unknown = {}): Promise<T> {
    if (this.#failed !== null) return Promise.reject(this.#failed)
    if (this.#pending !== null) return Promise.reject(new Error('NATIVE_PROTOCOL_CONCURRENT_REQUEST'))
    const id = ++this.#nextId
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => this.#fail(new Error('NATIVE_PROTOCOL_TIMEOUT')), this.#timeoutMs)
      this.#pending = { id, timer, resolve: value => resolve(value as T), reject }
      try { this.#write({ id, method, params }) }
      catch (error) { this.#fail(error instanceof Error ? error : new Error(String(error))) }
    })
  }
  close(): void { this.#fail(new Error('NATIVE_PROTOCOL_CLOSED')) }
}
