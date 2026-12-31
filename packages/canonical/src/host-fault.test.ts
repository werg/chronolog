import { expect, it } from 'vitest'
import { HostFaultError, hostFaultIn, throwHostFault } from './host-fault.js'

it('treats disallowed Wasm code generation as a HostFaultError', () => {
  const disallowed = new WebAssembly.CompileError('WebAssembly.Module(): Wasm code generation disallowed by embedder')
  const fault = hostFaultIn(disallowed)
  expect(fault).toBeInstanceOf(HostFaultError)
  expect(fault?.cause).toBe(disallowed)
  expect(() => throwHostFault(disallowed)).toThrow(HostFaultError)
})

it('does not treat a malformed Wasm CompileError as a HostFaultError', () => {
  const invalid = new WebAssembly.CompileError('WebAssembly.Module(): expected magic word')
  expect(hostFaultIn(invalid)).toBeNull()
  expect(() => throwHostFault(invalid)).not.toThrow()
})
