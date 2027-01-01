// Written by tools/build-sqlite-cas.ts; kept in a file of its own so entrypoints can know the
// pinned builtin ref without importing the SQLite driver or validator.
/** Custom WASM section name carrying `<bridge>\n<shim>` in a log-carried builtin body. */
export const BUILTIN_SECTION = 'chronolog.builtin'
/** The host bridge contract between Chronolog's SQLite-CAS driver and `sqlite-cas.wasm`. */
export const SQLITE_BRIDGE_ID = 'sqlite-bridge@2'
/** The `chronolog:sqlite` builtin body (`sqlite-cas.wasm` + `chronolog.builtin` shim section) this build carries. */
export const SQLITE_BUILTIN_REF = 'cas:sha256-2887ecd59f949e31e79569114b2c8337785f6c5209ec28b31c239c4e8e2ba100'
