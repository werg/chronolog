/**
 * `@chronolog/peer-session/sandbox`: what runs a log's programs, for a page that makes its own sandbox
 * (`LogApplicationSession.open`, `sandbox`). A session loads this code anyway. `./kernel` has it too, with all
 * that runs processes, which a page without any need not load.
 */
export { QuickJsSandbox, type QuickJsSandboxOptions } from '@chronolog/materializer/quickjs-sandbox'
