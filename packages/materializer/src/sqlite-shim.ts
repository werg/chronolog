/**
 * The QuickJS ES module shim exposed as `chronolog:sqlite` inside reducers.
 * Shared verbatim by `QuickJsSandbox`, `sqliteBuiltinBody`, and `tools/build-sqlite-cas.ts`
 * so the in-log `SQLITE_BUILTIN_REF` always commits to the exact shim + WASM pair.
 */
export const SQLITE_MODULE_SHIM = `
const _h = globalThis.__chronologHost;
const _sqlOpen = _h.sqlOpen, _sqlExec = _h.sqlExec, _sqlQuery = _h.sqlQuery, _sqlValidateExpr = _h.sqlValidateExpr, _sqlCommit = _h.sqlCommit, _sqlClose = _h.sqlClose;
const _parse = JSON.parse, _stringify = JSON.stringify, _Str = String;
delete _h.sqlOpen; delete _h.sqlExec; delete _h.sqlQuery; delete _h.sqlValidateExpr; delete _h.sqlCommit; delete _h.sqlClose;
export function openDb(dbRoot = null) {
  const handleId = _sqlOpen(dbRoot);
  return {
    exec(sql, params = [], options = {}) {
      return _parse(_sqlExec(handleId, _Str(sql), _stringify(params ?? []), _stringify(options ?? {})));
    },
    query(sql, params = []) {
      return _parse(_sqlQuery(handleId, _Str(sql), _stringify(params ?? [])));
    },
    validateExpr(table, sqlOp, expr) {
      _sqlValidateExpr(handleId, _Str(table), _Str(sqlOp), _Str(expr));
    },
    commit() {
      return _sqlCommit(handleId);
    },
    close() {
      _sqlClose(handleId);
    },
  };
}
`
