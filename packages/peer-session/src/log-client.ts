/**
 * Lean browser & Worker client entrypoint for Chronolog page logs (`@chronolog/peer-session/log-client`).
 * Exports `connectLogService`, `LogApplicationSession`, `LogSession`, IndexedDB storage, builtins,
 * worker helpers and authority/signing primitives with ZERO static references to server-side hosting
 * (`LogService`, `createLogServiceHandler`, `ObjectLog`, `HostCopies`) or main-thread UI views
 * (`live-view`, `view-store`, `application-binding`, `tools`).
 */
export * from './log-client-core.js'
export { IndexedDbBytesStore } from '@chronolog/records/indexeddb-browser'
