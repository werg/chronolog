/**
 * Where a host keeps this version's QuickJS (`@chronolog/peer-session/quickjs.wasm`), for a bundle that serves it elsewhere than
 * beside the package's own code. Nothing is imported here, so that a host's first chunk may say so.
 */
let provided: (() => Promise<WebAssembly.Module>) | null = null

/**
 * Every sandbox of this thread that is given no `wasmModule` takes it from `load`, asked when one is first needed. A worker
 * started from the host's own script says so for itself by running it.
 */
export function provideQuickJsWasm(load: () => Promise<WebAssembly.Module>): void { provided = load }

export const providedQuickJsWasm = (): Promise<WebAssembly.Module> | null => provided?.() ?? null
