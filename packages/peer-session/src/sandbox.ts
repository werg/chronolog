/**
 * Slim QuickJS reducer sandbox & worker host entrypoint (`@chronolog/peer-session/sandbox`):
 * avoids pulling WASI process runners, continuation compilers, or native proof checkers into
 * browser workers and Cloudflare Workers that only execute QuickJS reducers.
 */
export { QuickJsSandbox, type QuickJsSandboxOptions } from '@chronolog/materializer/quickjs-sandbox'
export { createInProcessSandbox } from '@chronolog/materializer/reducer-host-local'
export {
  createWorkerReducerHost,
  type ReducerHost,
  type WorkerReducerHostOptions,
} from '@chronolog/materializer/reducer-host'
