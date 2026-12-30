// Written by tools/build-sqlite-cas.ts; kept in a file of its own so entrypoints can know the
// pinned builtin ref without importing the SQLite driver or validator.
/** Custom WASM section name carrying `<bridge>\n<shim>` in a log-carried builtin body. */
export const BUILTIN_SECTION = 'chronolog.builtin'
/** The host bridge contract between Chronolog's SQLite-CAS driver and `sqlite-cas.wasm`. */
export const SQLITE_BRIDGE_ID = 'sqlite-bridge@1'
/** The `chronolog:sqlite` builtin body (`sqlite-cas.wasm` + `chronolog.builtin` shim section) this build carries. */
export const SQLITE_BUILTIN_REF = 'cas:sha256-9fd2e546ed882cfd65962c5fdbfecb33fd6ceffea7c3ee25c8343213496e22bd'
