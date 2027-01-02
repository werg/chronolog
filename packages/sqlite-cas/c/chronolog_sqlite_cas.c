#include "sqlite3.h"
#include "sqlite-vec.h"
#include <emscripten/emscripten.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

/*
 * Chronolog v2 SQLite-over-CAS WASM Engine
 * - Stock SQLite + FTS5 + sqlite-vec
 * - Minimal VFS delegating page I/O to host Merkle-paged CAS (4 KiB pages)
 * - Deterministic clock (VFS xCurrentTime = op_time(), localtime = fixed UTC)
 * - No ambient host access: built with SQLITE_OS_OTHER (no os_unix.c, so no syscalls, clock or
 *   environment), the CAS VFS as the only VFS (sqlite3_os_init below), gmtime/localtime computed
 *   here in C, and assert failures trapping here; the module imports only the js_* functions this
 *   file declares and Emscripten's memory-growth pair (tools/build-sqlite-cas.mjs checks the list)
 * - Disabled random()/randomblob()
 * - Kernel-bound actor(), op_id(), op_time() SQL scalar functions
 * - Three-mode sqlite3_set_authorizer: admin (0), user (1), readonly (2)
 * - Deterministic fuel via sqlite3_progress_handler (every 1000 VDBE opcodes)
 */

/* Host JS callbacks installed on Module._casHooks */
EM_JS(int, js_cas_read, (double offset, void* buf, int amt), {
  return Module._casHooks.read(offset, buf, amt);
});
EM_JS(int, js_cas_write, (double offset, const void* buf, int amt), {
  return Module._casHooks.write(offset, buf, amt);
});
EM_JS(int, js_cas_truncate, (double size), {
  return Module._casHooks.truncate(size);
});
EM_JS(double, js_cas_filesize, (), {
  return Module._casHooks.filesize();
});
/* Deterministic fuel metering: invoked every CHRONOLOG_PROGRESS_OPS VDBE opcodes; nonzero aborts the
 * statement with SQLITE_INTERRUPT (the host then reports vm:fuel_exhausted). */
EM_JS(int, js_progress, (), {
  const fn = Module._casHooks && Module._casHooks.progress;
  return fn ? fn() : 0;
});
EM_JS(int, js_ddl_authorize, (int action, const char* arg1, const char* arg2), {
  return Module._casHooks.ddlAuthorize(action, arg1 ? UTF8ToString(arg1) : "", arg2 ? UTF8ToString(arg2) : "");
});
EM_JS(char*, js_chronolog_topic_json, (const char* name), {
  const fn = Module._casHooks && Module._casHooks.topicJson;
  const res = fn ? fn(UTF8ToString(name)) : null;
  if (res === null || res === undefined) return 0;
  const len = lengthBytesUTF8(res) + 1;
  const ptr = _malloc(len);
  stringToUTF8(res, ptr, len);
  return ptr;
});
EM_JS(char*, js_chronolog_topic_last_op, (const char* name), {
  const fn = Module._casHooks && Module._casHooks.topicLastOpId;
  const res = fn ? fn(UTF8ToString(name)) : null;
  if (res === null || res === undefined) return 0;
  const len = lengthBytesUTF8(res) + 1;
  const ptr = _malloc(len);
  stringToUTF8(res, ptr, len);
  return ptr;
});
EM_JS(char*, js_chronolog_author_last_op, (const char* author), {
  const fn = Module._casHooks && Module._casHooks.authorLastOpId;
  const res = fn ? fn(UTF8ToString(author)) : null;
  if (res === null || res === undefined) return 0;
  const len = lengthBytesUTF8(res) + 1;
  const ptr = _malloc(len);
  stringToUTF8(res, ptr, len);
  return ptr;
});
EM_JS(char*, js_chronolog_topic_query, (const char* topic, const char* inputJson), {
  const fn = Module._casHooks && Module._casHooks.topicQueryJson;
  const res = fn ? fn(UTF8ToString(topic), inputJson ? UTF8ToString(inputJson) : "null") : null;
  if (res === null || res === undefined) return 0;
  const len = lengthBytesUTF8(res) + 1;
  const ptr = _malloc(len);
  stringToUTF8(res, ptr, len);
  return ptr;
});
EM_JS(int, js_chronolog_topics_count, (), {
  const fn = Module._casHooks && Module._casHooks.topicsCount;
  return fn ? fn() : 0;
});
EM_JS(char*, js_chronolog_topics_col, (int row, int col), {
  const fn = Module._casHooks && Module._casHooks.topicsCol;
  const res = fn ? fn(row, col) : null;
  if (res === null || res === undefined) return 0;
  const len = lengthBytesUTF8(res) + 1;
  const ptr = _malloc(len);
  stringToUTF8(res, ptr, len);
  return ptr;
});
EM_JS(int, js_chronolog_can, (const char* word, const char* who, const char* at), {
  const fn = Module._casHooks && Module._casHooks.can;
  return fn ? (fn(UTF8ToString(word), UTF8ToString(who), at ? UTF8ToString(at) : undefined) ? 1 : 0) : 0;
});
EM_JS(char*, js_chronolog_via_head, (const char* word, const char* who, const char* at), {
  const fn = Module._casHooks && Module._casHooks.viaHead;
  const res = fn ? fn(UTF8ToString(word), UTF8ToString(who), at ? UTF8ToString(at) : undefined) : null;
  if (res === null || res === undefined) return 0;
  const len = lengthBytesUTF8(res) + 1;
  const ptr = _malloc(len);
  stringToUTF8(res, ptr, len);
  return ptr;
});
EM_JS(int, js_chronolog_in_circle, (const char* circle, const char* who), {
  const fn = Module._casHooks && Module._casHooks.inCircle;
  return fn ? (fn(UTF8ToString(circle), UTF8ToString(who)) ? 1 : 0) : 0;
});

/* gmtime/localtime in C (Emscripten's libc computes them in JavaScript, a host import), and the
 * SQLite 'localtime' modifier is ALWAYS fixed UTC. Proleptic Gregorian calendar, any time_t. */
struct tm* gmtime_r(const time_t* timer, struct tm* result) {
  long long t = (long long)*timer;
  long long days = t / 86400, secs = t % 86400;
  if (secs < 0) { secs += 86400; days -= 1; }
  result->tm_hour = (int)(secs / 3600);
  result->tm_min = (int)((secs % 3600) / 60);
  result->tm_sec = (int)(secs % 60);
  result->tm_wday = (int)(((days % 7) + 11) % 7); /* 1970-01-01 was a Thursday (4) */
  /* Days to civil date (H. Hinnant's algorithm), eras of 400 years from 0000-03-01 */
  long long z = days + 719468;
  long long era = (z >= 0 ? z : z - 146096) / 146097;
  long long doe = z - era * 146097;
  long long yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  long long doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  long long mp = (5 * doy + 2) / 153;
  int mday = (int)(doy - (153 * mp + 2) / 5 + 1);
  int mon = (int)(mp < 10 ? mp + 3 : mp - 9);
  long long year = yoe + era * 400 + (mon <= 2 ? 1 : 0);
  int leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
  static const int before[12] = { 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334 };
  result->tm_year = (int)(year - 1900);
  result->tm_mon = mon - 1;
  result->tm_mday = mday;
  result->tm_yday = before[mon - 1] + mday - 1 + (leap && mon > 2 ? 1 : 0);
  result->tm_isdst = 0;
  result->tm_gmtoff = 0;
  result->tm_zone = "UTC";
  return result;
}
struct tm* gmtime(const time_t* timer) {
  static struct tm g_tm;
  return gmtime_r(timer, &g_tm);
}
struct tm* localtime_r(const time_t* timer, struct tm* result) {
  return gmtime_r(timer, result);
}
struct tm* localtime(const time_t* timer) {
  return gmtime(timer);
}

/* A failed assert (sqlite-vec checks its arguments) traps here instead of calling into the host */
void __assert_fail(const char* expr, const char* file, int line, const char* func) {
  (void)expr; (void)file; (void)line; (void)func;
  __builtin_trap();
}

/* Kernel-bound execution context (never set from JS reducer arguments) */
/* Whoever wrote is named by the id of their key: 32 bytes, lowercase hex. */
#define CHRONOLOG_ACTOR_HEX_LEN (32 * 2)
static char g_actor[CHRONOLOG_ACTOR_HEX_LEN + 1];
static char g_op_id[65] = "0000000000000000000000000000000000000000000000000000000000000000";
/* The id the fold's last-write lookups name this write by: a page log's fact id, else the op id. */
static char g_fact_id[65] = "0000000000000000000000000000000000000000000000000000000000000000";
static char g_operation_id[257] = "";
static char g_visibility[17] = "";
static sqlite3_int64 g_op_time_ms = 0;
static int g_auth_mode = 0; /* 0 = admin, 1 = user, 2 = readonly */

/* ── Minimal CAS VFS ──────────────────────────────────────────────────────── */

typedef struct {
  sqlite3_file base;
  int is_main;
} CasFile;

static int casClose(sqlite3_file* f) { (void)f; return SQLITE_OK; }
static int casRead(sqlite3_file* f, void* buf, int iAmt, sqlite3_int64 iOfst) {
  CasFile* cf = (CasFile*)f;
  if (!cf->is_main) { memset(buf, 0, (size_t)iAmt); return SQLITE_IOERR_SHORT_READ; }
  return js_cas_read((double)iOfst, buf, iAmt);
}
static int casWrite(sqlite3_file* f, const void* buf, int iAmt, sqlite3_int64 iOfst) {
  CasFile* cf = (CasFile*)f;
  if (!cf->is_main) return SQLITE_OK;
  return js_cas_write((double)iOfst, buf, iAmt);
}
static int casTruncate(sqlite3_file* f, sqlite3_int64 size) {
  CasFile* cf = (CasFile*)f;
  if (!cf->is_main) return SQLITE_OK;
  return js_cas_truncate((double)size);
}
static int casSync(sqlite3_file* f, int flags) { (void)f; (void)flags; return SQLITE_OK; }
static int casFileSize(sqlite3_file* f, sqlite3_int64* pSize) {
  CasFile* cf = (CasFile*)f;
  *pSize = cf->is_main ? (sqlite3_int64)js_cas_filesize() : 0;
  return SQLITE_OK;
}
static int casLock(sqlite3_file* f, int eLock) { (void)f; (void)eLock; return SQLITE_OK; }
static int casUnlock(sqlite3_file* f, int eLock) { (void)f; (void)eLock; return SQLITE_OK; }
static int casCheckReservedLock(sqlite3_file* f, int* pResOut) { (void)f; *pResOut = 0; return SQLITE_OK; }
static int casFileControl(sqlite3_file* f, int op, void* pArg) {
  (void)f;
  if (op == SQLITE_FCNTL_SIZE_HINT) return SQLITE_OK;
  if (op == SQLITE_FCNTL_PRAGMA) return SQLITE_NOTFOUND;
  (void)pArg;
  return SQLITE_NOTFOUND;
}
static int casSectorSize(sqlite3_file* f) { (void)f; return 4096; }
static int casDeviceCharacteristics(sqlite3_file* f) {
  (void)f;
  return SQLITE_IOCAP_ATOMIC4K | SQLITE_IOCAP_SAFE_APPEND | SQLITE_IOCAP_SEQUENTIAL;
}

static const sqlite3_io_methods g_cas_io = {
  1, casClose, casRead, casWrite, casTruncate, casSync, casFileSize,
  casLock, casUnlock, casCheckReservedLock, casFileControl, casSectorSize, casDeviceCharacteristics
};

static int vfsOpen(sqlite3_vfs* vfs, const char* zName, sqlite3_file* pFile, int flags, int* pOutFlags) {
  (void)vfs;
  CasFile* cf = (CasFile*)pFile;
  cf->base.pMethods = &g_cas_io;
  cf->is_main = (flags & SQLITE_OPEN_MAIN_DB) != 0 && zName != NULL && strcmp(zName, "cas.db") == 0;
  if (pOutFlags) *pOutFlags = flags;
  return SQLITE_OK;
}
static int vfsDelete(sqlite3_vfs* vfs, const char* zName, int syncDir) { (void)vfs; (void)zName; (void)syncDir; return SQLITE_OK; }
static int vfsAccess(sqlite3_vfs* vfs, const char* zName, int flags, int* pResOut) {
  (void)vfs; (void)flags;
  *pResOut = (zName && strcmp(zName, "cas.db") == 0 && js_cas_filesize() > 0) ? 1 : 0;
  return SQLITE_OK;
}
static int vfsFullPathname(sqlite3_vfs* vfs, const char* zName, int nOut, char* zOut) {
  (void)vfs;
  strncpy(zOut, zName ? zName : "cas.db", (size_t)(nOut - 1));
  zOut[nOut - 1] = '\0';
  return SQLITE_OK;
}
static int vfsRandomness(sqlite3_vfs* vfs, int nByte, char* zOut) {
  (void)vfs;
  /* Deterministic zero fill; SQL random() is separately disabled. */
  memset(zOut, 0, (size_t)nByte);
  return nByte;
}
static int vfsSleep(sqlite3_vfs* vfs, int microseconds) { (void)vfs; (void)microseconds; return 0; }
static int vfsCurrentTimeInt64(sqlite3_vfs* vfs, sqlite3_int64* piNow) {
  (void)vfs;
  /* Unix epoch 1970-01-01 00:00:00 UTC in Julian day milliseconds = 210866760000000 */
  *piNow = 210866760000000LL + g_op_time_ms;
  return SQLITE_OK;
}
static int vfsCurrentTime(sqlite3_vfs* vfs, double* prNow) {
  sqlite3_int64 ms = 0;
  vfsCurrentTimeInt64(vfs, &ms);
  *prNow = (double)ms / 86400000.0;
  return SQLITE_OK;
}

static sqlite3_vfs g_cas_vfs = {
  2,
  sizeof(CasFile),
  256,
  NULL,
  "chronolog-cas",
  NULL,
  vfsOpen,
  vfsDelete,
  vfsAccess,
  vfsFullPathname,
  NULL, NULL, NULL, NULL,
  vfsRandomness,
  vfsSleep,
  vfsCurrentTime,
  NULL,
  vfsCurrentTimeInt64
};

/* SQLITE_OS_OTHER: SQLite has no built-in VFS; the CAS VFS is the default and only one */
int sqlite3_os_init(void) { return sqlite3_vfs_register(&g_cas_vfs, 1); }
int sqlite3_os_end(void) { return SQLITE_OK; }

/* ── Deterministic SQL functions ──────────────────────────────────────────── */

static void returnMallocTextOrNull(sqlite3_context* ctx, char* ptr) {
  if (!ptr) { sqlite3_result_null(ctx); return; }
  sqlite3_result_text(ctx, ptr, -1, free);
}
static void fnActor(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
  (void)argc; (void)argv;
  sqlite3_result_text(ctx, g_actor, CHRONOLOG_ACTOR_HEX_LEN, SQLITE_TRANSIENT);
}
static void fnOpId(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
  (void)argc; (void)argv;
  sqlite3_result_text(ctx, g_op_id, 64, SQLITE_TRANSIENT);
}
static void fnOpTime(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
  (void)argc; (void)argv;
  sqlite3_result_int64(ctx, g_op_time_ms);
}
static void fnOperationId(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
  (void)argc; (void)argv;
  if (g_operation_id[0] == '\0') { sqlite3_result_null(ctx); return; }
  sqlite3_result_text(ctx, g_operation_id, -1, SQLITE_TRANSIENT);
}
static void fnTxVisibility(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
  (void)argc; (void)argv;
  if (g_visibility[0] == '\0') { sqlite3_result_null(ctx); return; }
  sqlite3_result_text(ctx, g_visibility, -1, SQLITE_TRANSIENT);
}
static void fnChronologTopic(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
  if (argc != 1 || sqlite3_value_type(argv[0]) != SQLITE_TEXT) { sqlite3_result_null(ctx); return; }
  const char* name = (const char*)sqlite3_value_text(argv[0]);
  returnMallocTextOrNull(ctx, name ? js_chronolog_topic_json(name) : NULL);
}
static void fnChronologTopicLastOp(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
  if (argc != 1 || sqlite3_value_type(argv[0]) != SQLITE_TEXT) { sqlite3_result_null(ctx); return; }
  const char* name = (const char*)sqlite3_value_text(argv[0]);
  returnMallocTextOrNull(ctx, name ? js_chronolog_topic_last_op(name) : NULL);
}
static void fnChronologAuthorLastOp(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
  const char* author = g_actor;
  if (argc == 1 && sqlite3_value_type(argv[0]) == SQLITE_TEXT) {
    author = (const char*)sqlite3_value_text(argv[0]);
  }
  returnMallocTextOrNull(ctx, author ? js_chronolog_author_last_op(author) : NULL);
}
static void fnChronologTopicQuery(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
  if (argc < 1 || sqlite3_value_type(argv[0]) != SQLITE_TEXT) { sqlite3_result_null(ctx); return; }
  const char* topic = (const char*)sqlite3_value_text(argv[0]);
  const char* inputJson = (argc >= 2 && sqlite3_value_type(argv[1]) == SQLITE_TEXT)
    ? (const char*)sqlite3_value_text(argv[1]) : "null";
  returnMallocTextOrNull(ctx, topic ? js_chronolog_topic_query(topic, inputJson) : NULL);
}
/* An argument of a rights question that may be left out: absent or NULL it stands for `fallback`. Anything else but
 * text names nobody and no place: 0, and nothing is asked about the fallback in its stead. */
static int optionalText(int argc, sqlite3_value** argv, int i, const char* fallback, const char** out) {
  *out = fallback;
  if (i >= argc || sqlite3_value_type(argv[i]) == SQLITE_NULL) return 1;
  if (sqlite3_value_type(argv[i]) != SQLITE_TEXT) return 0;
  *out = (const char*)sqlite3_value_text(argv[i]);
  return *out != NULL;
}
/* chronolog_can(word[, who[, at]]): `who` defaults to the actor, `at` to the topic that runs (the host knows it). */
static void fnChronologCan(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
  const char* who;
  const char* at;
  if (argc < 1 || sqlite3_value_type(argv[0]) != SQLITE_TEXT ||
      !optionalText(argc, argv, 1, g_actor, &who) || !optionalText(argc, argv, 2, NULL, &at)) {
    sqlite3_result_int(ctx, 0);
    return;
  }
  const char* word = (const char*)sqlite3_value_text(argv[0]);
  sqlite3_result_int(ctx, word ? js_chronolog_can(word, who, at) : 0);
}
/* chronolog_via_head(word[, who[, at]]), as chronolog_can: who is at the head of the power by which `who` has the word, or NULL. */
static void fnChronologViaHead(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
  const char* who;
  const char* at;
  if (argc < 1 || sqlite3_value_type(argv[0]) != SQLITE_TEXT ||
      !optionalText(argc, argv, 1, g_actor, &who) || !optionalText(argc, argv, 2, NULL, &at)) {
    sqlite3_result_null(ctx);
    return;
  }
  const char* word = (const char*)sqlite3_value_text(argv[0]);
  returnMallocTextOrNull(ctx, word ? js_chronolog_via_head(word, who, at) : NULL);
}
/* chronolog_in_circle(id[, who]): `who` defaults to the actor. */
static void fnChronologInCircle(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
  const char* who;
  if (argc < 1 || sqlite3_value_type(argv[0]) != SQLITE_TEXT || !optionalText(argc, argv, 1, g_actor, &who)) {
    sqlite3_result_int(ctx, 0);
    return;
  }
  const char* circle = (const char*)sqlite3_value_text(argv[0]);
  sqlite3_result_int(ctx, circle ? js_chronolog_in_circle(circle, who) : 0);
}
static void fnDisabledRandom(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
  (void)argc; (void)argv;
  sqlite3_result_error(ctx, "NONDETERMINISTIC_SQL_RANDOM_DISABLED", -1);
}

/* ── Eponymous Read-Only Virtual Tables (chronolog_tx, chronolog_topics) ── */

typedef struct {
  sqlite3_vtab base;
  int kind; /* 0 = tx, 1 = topics */
} ChronologVtab;

typedef struct {
  sqlite3_vtab_cursor base;
  int kind;
  int row;
  int count;
} ChronologCursor;

static int cvConnect(sqlite3* db, void* pAux, int argc, const char* const* argv, sqlite3_vtab** ppVtab, char** pzErr) {
  (void)argc; (void)argv; (void)pzErr;
  int kind = (int)(intptr_t)pAux;
  const char* schema =
    kind == 0 ? "CREATE TABLE x(op_id TEXT, author TEXT, author_timestamp_ms INTEGER, operation_id TEXT, visibility TEXT, fact_id TEXT)" :
                "CREATE TABLE x(topic TEXT, last_op_id TEXT, state_json TEXT)";
  int rc = sqlite3_declare_vtab(db, schema);
  if (rc != SQLITE_OK) return rc;
  ChronologVtab* vt = (ChronologVtab*)sqlite3_malloc(sizeof(ChronologVtab));
  if (!vt) return SQLITE_NOMEM;
  memset(vt, 0, sizeof(ChronologVtab));
  vt->kind = kind;
  *ppVtab = &vt->base;
  return SQLITE_OK;
}
static int cvDisconnect(sqlite3_vtab* pVtab) { sqlite3_free(pVtab); return SQLITE_OK; }
static int cvBestIndex(sqlite3_vtab* pVtab, sqlite3_index_info* pInfo) {
  (void)pVtab;
  pInfo->estimatedCost = 10.0;
  pInfo->estimatedRows = 10;
  return SQLITE_OK;
}
static int cvOpen(sqlite3_vtab* pVtab, sqlite3_vtab_cursor** ppCursor) {
  ChronologVtab* vt = (ChronologVtab*)pVtab;
  ChronologCursor* cur = (ChronologCursor*)sqlite3_malloc(sizeof(ChronologCursor));
  if (!cur) return SQLITE_NOMEM;
  memset(cur, 0, sizeof(ChronologCursor));
  cur->kind = vt->kind;
  *ppCursor = &cur->base;
  return SQLITE_OK;
}
static int cvClose(sqlite3_vtab_cursor* pCur) { sqlite3_free(pCur); return SQLITE_OK; }
static int cvFilter(sqlite3_vtab_cursor* pCur, int idxNum, const char* idxStr, int argc, sqlite3_value** argv) {
  (void)idxNum; (void)idxStr; (void)argc; (void)argv;
  ChronologCursor* cur = (ChronologCursor*)pCur;
  cur->row = 0;
  if (cur->kind == 0) {
    cur->count = 1;
  } else {
    cur->count = js_chronolog_topics_count();
  }
  return SQLITE_OK;
}
static int cvNext(sqlite3_vtab_cursor* pCur) { ((ChronologCursor*)pCur)->row++; return SQLITE_OK; }
static int cvEof(sqlite3_vtab_cursor* pCur) {
  ChronologCursor* cur = (ChronologCursor*)pCur;
  return cur->row >= cur->count ? 1 : 0;
}
static int cvRowid(sqlite3_vtab_cursor* pCur, sqlite3_int64* pRowid) {
  *pRowid = ((ChronologCursor*)pCur)->row + 1;
  return SQLITE_OK;
}
static int cvColumn(sqlite3_vtab_cursor* pCur, sqlite3_context* ctx, int col) {
  ChronologCursor* cur = (ChronologCursor*)pCur;
  if (cur->kind == 0) {
    if (col == 0) sqlite3_result_text(ctx, g_op_id, 64, SQLITE_TRANSIENT);
    else if (col == 1) sqlite3_result_text(ctx, g_actor, CHRONOLOG_ACTOR_HEX_LEN, SQLITE_TRANSIENT);
    else if (col == 2) sqlite3_result_int64(ctx, g_op_time_ms);
    else if (col == 3) { if (g_operation_id[0]) sqlite3_result_text(ctx, g_operation_id, -1, SQLITE_TRANSIENT); else sqlite3_result_null(ctx); }
    else if (col == 4) { if (g_visibility[0]) sqlite3_result_text(ctx, g_visibility, -1, SQLITE_TRANSIENT); else sqlite3_result_null(ctx); }
    else if (col == 5) sqlite3_result_text(ctx, g_fact_id, 64, SQLITE_TRANSIENT);
    else sqlite3_result_null(ctx);
    return SQLITE_OK;
  }
  returnMallocTextOrNull(ctx, js_chronolog_topics_col(cur->row, col));
  return SQLITE_OK;
}

static sqlite3_module g_chronolog_vtab_module = {
  0,
  NULL,         /* xCreate = NULL -> eponymous-only, cannot be CREATE VIRTUAL TABLE'd */
  cvConnect,
  cvBestIndex,
  cvDisconnect,
  NULL,         /* xDestroy */
  cvOpen,
  cvClose,
  cvFilter,
  cvNext,
  cvEof,
  cvColumn,
  cvRowid,
  NULL,         /* xUpdate = NULL -> strictly read-only! */
  NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

/* ── Three-mode authorizer ────────────────────────────────────────────────── */

static int startsWithNoCase(const char* s, const char* prefix) {
  if (!s || !prefix) return 0;
  return strncasecmp(s, prefix, strlen(prefix)) == 0;
}

static int isReservedTable(const char* name) {
  return startsWithNoCase(name, "_rls_") || startsWithNoCase(name, "_chronolog_") || startsWithNoCase(name, "sqlite_") || startsWithNoCase(name, "chronolog_");
}

static int isAllowedVtab(const char* mod) {
  if (!mod) return 0;
  return strcasecmp(mod, "fts5") == 0 || strcasecmp(mod, "vec0") == 0;
}

static int chronologAuthorizer(
  void* userData,
  int action,
  const char* arg1,
  const char* arg2,
  const char* dbName,
  const char* triggerOrView
) {
  (void)userData;
  (void)dbName;

  /* Always forbid attach/detach/temp/random */
  if (action == SQLITE_ATTACH || action == SQLITE_DETACH ||
      action == SQLITE_CREATE_TEMP_TABLE || action == SQLITE_CREATE_TEMP_INDEX ||
      action == SQLITE_CREATE_TEMP_TRIGGER || action == SQLITE_CREATE_TEMP_VIEW ||
      action == SQLITE_DROP_TEMP_TABLE || action == SQLITE_DROP_TEMP_INDEX ||
      action == SQLITE_DROP_TEMP_TRIGGER || action == SQLITE_DROP_TEMP_VIEW) {
    return SQLITE_DENY;
  }
  if (action == SQLITE_FUNCTION && arg2 &&
      (strcasecmp(arg2, "random") == 0 || strcasecmp(arg2, "randomblob") == 0 ||
       strcasecmp(arg2, "sqlite_compileoption_used") == 0 || strcasecmp(arg2, "sqlite_compileoption_get") == 0)) {
    return SQLITE_DENY;
  }

  /* mode 2 = readonly: strictly SELECT, READ, FUNCTION, RECURSIVE, and read-only page_size/data_version (for vec0/fts5) */
  if (g_auth_mode == 2) {
    if (action == SQLITE_SELECT || action == SQLITE_READ || action == SQLITE_FUNCTION || action == SQLITE_RECURSIVE) {
      return SQLITE_OK;
    }
    if (action == SQLITE_PRAGMA && arg1 && arg2 == NULL &&
        (strcasecmp(arg1, "page_size") == 0 || strcasecmp(arg1, "data_version") == 0)) {
      return SQLITE_OK;
    }
    return SQLITE_DENY;
  }

  /* mode 0 = admin: allow DDL + DML + triggers (except unsafe pragmas/vtables) */
  if (g_auth_mode == 0) {
    if (action == SQLITE_CREATE_VTABLE || action == SQLITE_DROP_VTABLE) {
      return isAllowedVtab(arg2) ? SQLITE_OK : SQLITE_DENY;
    }
    if (action == SQLITE_PRAGMA) {
      if (arg1 && (
          strcasecmp(arg1, "table_info") == 0 || strcasecmp(arg1, "index_list") == 0 ||
          strcasecmp(arg1, "table_xinfo") == 0 || strcasecmp(arg1, "foreign_key_list") == 0 ||
          (arg2 == NULL && (strcasecmp(arg1, "page_size") == 0 || strcasecmp(arg1, "data_version") == 0)))) {
        return SQLITE_OK;
      }
      return SQLITE_DENY;
    }
    return SQLITE_OK;
  }

  /* mode 1 = user: DML allowed (excluding _rls_ writes; sqlite_master direct DML is blocked by DEFENSIVE=1), triggers ALWAYS forbidden, optional DDL allowlist */
  if (action == SQLITE_SELECT || action == SQLITE_READ || action == SQLITE_FUNCTION || action == SQLITE_RECURSIVE) {
    return SQLITE_OK;
  }
  if (action == SQLITE_INSERT || action == SQLITE_UPDATE || action == SQLITE_DELETE) {
    /* Allow triggers installed by admin (_rls_*) to mutate _rls_ or _chronolog_ tables, never allow user SQL to mutate them directly;
       sqlite_master/sqlite_schema internal DDL writes are allowed here because DEFENSIVE=1 blocks direct user DML on them. */
    if ((startsWithNoCase(arg1, "_rls_") || startsWithNoCase(arg1, "_chronolog_")) &&
        (!triggerOrView || !startsWithNoCase(triggerOrView, "_rls_"))) {
      return SQLITE_DENY;
    }
    if (startsWithNoCase(arg1, "sqlite_") && strcasecmp(arg1, "sqlite_master") != 0 && strcasecmp(arg1, "sqlite_schema") != 0) {
      return SQLITE_DENY;
    }
    return SQLITE_OK;
  }
  if (action == SQLITE_PRAGMA) {
    /* Allow read-only page_size and data_version pragmas required internally by FTS5 and sqlite-vec (vec0) during DML. */
    if (arg1 && arg2 == NULL &&
        (strcasecmp(arg1, "page_size") == 0 || strcasecmp(arg1, "data_version") == 0)) {
      return SQLITE_OK;
    }
    return SQLITE_DENY;
  }
  if (action == SQLITE_CREATE_TRIGGER || action == SQLITE_DROP_TRIGGER ||
      action == SQLITE_ANALYZE || action == SQLITE_TRANSACTION || action == SQLITE_SAVEPOINT) {
    return SQLITE_DENY;
  }
  if (action == SQLITE_REINDEX) {
    if (startsWithNoCase(arg1, "_rls_")) return SQLITE_DENY;
    return js_ddl_authorize(action, arg1, arg2) ? SQLITE_OK : SQLITE_DENY;
  }
  if (action == SQLITE_CREATE_VTABLE || action == SQLITE_DROP_VTABLE) {
    if (!isAllowedVtab(arg2) || isReservedTable(arg1)) return SQLITE_DENY;
    return js_ddl_authorize(action, arg1, arg2) ? SQLITE_OK : SQLITE_DENY;
  }
  if (action == SQLITE_CREATE_INDEX || action == SQLITE_DROP_INDEX) {
    if (startsWithNoCase(arg1, "_rls_") || isReservedTable(arg2)) return SQLITE_DENY;
    return js_ddl_authorize(action, arg1, arg2) ? SQLITE_OK : SQLITE_DENY;
  }
  if (action == SQLITE_CREATE_TABLE || action == SQLITE_DROP_TABLE || action == SQLITE_ALTER_TABLE ||
      action == SQLITE_CREATE_VIEW || action == SQLITE_DROP_VIEW) {
    if (isReservedTable(arg1) || isReservedTable(arg2)) return SQLITE_DENY;
    return js_ddl_authorize(action, arg1, arg2) ? SQLITE_OK : SQLITE_DENY;
  }
  return SQLITE_DENY;
}

/* ── Deterministic fuel ───────────────────────────────────────────────────── */

#define CHRONOLOG_PROGRESS_OPS 1000
static int chronologProgress(void* arg) { (void)arg; return js_progress(); }

/* ── Exported C API ───────────────────────────────────────────────────────── */

EMSCRIPTEN_KEEPALIVE int chronolog_init(void) {
  memset(g_actor, '0', CHRONOLOG_ACTOR_HEX_LEN);
  g_actor[CHRONOLOG_ACTOR_HEX_LEN] = '\0';
  int rc = sqlite3_vfs_register(&g_cas_vfs, 1);
  if (rc != SQLITE_OK) return rc;
  return sqlite3_auto_extension((void(*)(void))sqlite3_vec_init);
}

EMSCRIPTEN_KEEPALIVE void chronolog_set_context(const char* actor, const char* opId, const char* factId, double opTimeMs) {
  if (actor && strlen(actor) == CHRONOLOG_ACTOR_HEX_LEN) { memcpy(g_actor, actor, sizeof(g_actor)); }
  else { memset(g_actor, '0', CHRONOLOG_ACTOR_HEX_LEN); g_actor[CHRONOLOG_ACTOR_HEX_LEN] = '\0'; }
  if (opId && strlen(opId) == 64) { memcpy(g_op_id, opId, 65); }
  else { memset(g_op_id, '0', 64); g_op_id[64] = '\0'; }
  if (factId && strlen(factId) == 64) { memcpy(g_fact_id, factId, 65); }
  else { memcpy(g_fact_id, g_op_id, 65); }
  g_op_time_ms = (sqlite3_int64)opTimeMs;
}

EMSCRIPTEN_KEEPALIVE void chronolog_set_tx_meta(const char* operationId, const char* visibility) {
  if (operationId && operationId[0]) {
    strncpy(g_operation_id, operationId, sizeof(g_operation_id) - 1);
    g_operation_id[sizeof(g_operation_id) - 1] = '\0';
  } else {
    g_operation_id[0] = '\0';
  }
  if (visibility && visibility[0]) {
    strncpy(g_visibility, visibility, sizeof(g_visibility) - 1);
    g_visibility[sizeof(g_visibility) - 1] = '\0';
  } else {
    g_visibility[0] = '\0';
  }
}

EMSCRIPTEN_KEEPALIVE void chronolog_set_mode(int mode) {
  g_auth_mode = mode;
}

EMSCRIPTEN_KEEPALIVE sqlite3* chronolog_open(void) {
  sqlite3* db = NULL;
  int rc = sqlite3_open_v2("cas.db", &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, "chronolog-cas");
  if (rc != SQLITE_OK || !db) {
    if (db) sqlite3_close_v2(db);
    return NULL;
  }
  int applied = 0;
  sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, &applied);
  sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, &applied);
  sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0, &applied);
  sqlite3_db_config(db, SQLITE_DBCONFIG_DQS_DML, 0, &applied);
  sqlite3_db_config(db, SQLITE_DBCONFIG_DQS_DDL, 0, &applied);
  sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 4 * 1024 * 1024);
  sqlite3_limit(db, SQLITE_LIMIT_SQL_LENGTH, 512 * 1024);
  sqlite3_limit(db, SQLITE_LIMIT_EXPR_DEPTH, 128);
  sqlite3_limit(db, SQLITE_LIMIT_COMPOUND_SELECT, 64);
  sqlite3_extended_result_codes(db, 1);

  /* Register deterministic kernel-bound functions, read-only introspection vtabs, and disable random() */
  int detFlags = SQLITE_UTF8 | SQLITE_DETERMINISTIC | SQLITE_INNOCUOUS;
  sqlite3_create_function_v2(db, "actor", 0, detFlags, NULL, fnActor, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "op_id", 0, detFlags, NULL, fnOpId, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "op_time", 0, detFlags, NULL, fnOpTime, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "operation_id", 0, detFlags, NULL, fnOperationId, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "tx_visibility", 0, detFlags, NULL, fnTxVisibility, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "chronolog_topic", 1, detFlags, NULL, fnChronologTopic, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "chronolog_topic_last_op", 1, detFlags, NULL, fnChronologTopicLastOp, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "chronolog_author_last_op", 0, detFlags, NULL, fnChronologAuthorLastOp, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "chronolog_author_last_op", 1, detFlags, NULL, fnChronologAuthorLastOp, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "chronolog_topic_query", 1, detFlags, NULL, fnChronologTopicQuery, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "chronolog_topic_query", 2, detFlags, NULL, fnChronologTopicQuery, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "chronolog_can", 1, detFlags, NULL, fnChronologCan, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "chronolog_can", 2, detFlags, NULL, fnChronologCan, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "chronolog_can", 3, detFlags, NULL, fnChronologCan, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "chronolog_via_head", 1, detFlags, NULL, fnChronologViaHead, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "chronolog_via_head", 2, detFlags, NULL, fnChronologViaHead, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "chronolog_via_head", 3, detFlags, NULL, fnChronologViaHead, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "chronolog_in_circle", 1, detFlags, NULL, fnChronologInCircle, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "chronolog_in_circle", 2, detFlags, NULL, fnChronologInCircle, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "random", 0, SQLITE_UTF8, NULL, fnDisabledRandom, NULL, NULL, NULL);
  sqlite3_create_function_v2(db, "randomblob", 1, SQLITE_UTF8, NULL, fnDisabledRandom, NULL, NULL, NULL);
  sqlite3_create_module(db, "chronolog_tx", &g_chronolog_vtab_module, (void*)(intptr_t)0);
  sqlite3_create_module(db, "chronolog_topics", &g_chronolog_vtab_module, (void*)(intptr_t)1);

  /* Configure deterministic in-memory journal & fixed 4 KiB page size BEFORE installing authorizer */
  g_auth_mode = 0;
  sqlite3_set_authorizer(db, NULL, NULL);
  rc = sqlite3_exec(db,
    "PRAGMA page_size = 4096;"
    "PRAGMA journal_mode = MEMORY;"
    "PRAGMA synchronous = OFF;"
    "PRAGMA temp_store = MEMORY;"
    "PRAGMA foreign_keys = ON;"
    "PRAGMA recursive_triggers = ON;",
    NULL, NULL, NULL);
  if (rc != SQLITE_OK) {
    sqlite3_close_v2(db);
    return NULL;
  }
  sqlite3_set_authorizer(db, chronologAuthorizer, NULL);
  sqlite3_progress_handler(db, CHRONOLOG_PROGRESS_OPS, chronologProgress, NULL);
  sqlite3_set_last_insert_rowid(db, 0);
  return db;
}

EMSCRIPTEN_KEEPALIVE int chronolog_close(sqlite3* db) {
  if (!db) return SQLITE_OK;
  sqlite3_set_authorizer(db, NULL, NULL);
  return sqlite3_close_v2(db);
}

EMSCRIPTEN_KEEPALIVE const char* chronolog_errmsg(sqlite3* db) {
  return db ? sqlite3_errmsg(db) : "SQLITE_NULL_DB";
}

EMSCRIPTEN_KEEPALIVE int chronolog_changes(sqlite3* db) {
  return db ? sqlite3_changes(db) : 0;
}

EMSCRIPTEN_KEEPALIVE double chronolog_last_insert_rowid(sqlite3* db) {
  return db ? (double)sqlite3_last_insert_rowid(db) : 0.0;
}

EMSCRIPTEN_KEEPALIVE void chronolog_reset_rowid(sqlite3* db) {
  if (db) sqlite3_set_last_insert_rowid(db, 0);
}

/* Prepare a single statement; rejects if pzTail has trailing non-whitespace when requireSingle != 0. */
EMSCRIPTEN_KEEPALIVE int chronolog_prepare(sqlite3* db, const char* sql, int requireSingle, sqlite3_stmt** outStmt, const char** outTail) {
  const char* tail = NULL;
  sqlite3_stmt* stmt = NULL;
  int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, &tail);
  if (rc != SQLITE_OK) {
    if (stmt) sqlite3_finalize(stmt);
    *outStmt = NULL;
    if (outTail) *outTail = NULL;
    return rc;
  }
  if (requireSingle && tail) {
    const char* p = tail;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ';') p++;
    if (*p != '\0') {
      if (stmt) sqlite3_finalize(stmt);
      *outStmt = NULL;
      if (outTail) *outTail = tail;
      return SQLITE_MISUSE;
    }
  }
  *outStmt = stmt;
  if (outTail) *outTail = tail;
  return SQLITE_OK;
}

EMSCRIPTEN_KEEPALIVE int chronolog_step(sqlite3_stmt* stmt) { return sqlite3_step(stmt); }
EMSCRIPTEN_KEEPALIVE int chronolog_finalize(sqlite3_stmt* stmt) { return sqlite3_finalize(stmt); }
EMSCRIPTEN_KEEPALIVE int chronolog_bind_null(sqlite3_stmt* s, int i) { return sqlite3_bind_null(s, i); }
EMSCRIPTEN_KEEPALIVE int chronolog_bind_int64(sqlite3_stmt* s, int i, double v) { return sqlite3_bind_int64(s, i, (sqlite3_int64)v); }
EMSCRIPTEN_KEEPALIVE int chronolog_bind_double(sqlite3_stmt* s, int i, double v) { return sqlite3_bind_double(s, i, v); }
EMSCRIPTEN_KEEPALIVE int chronolog_bind_text(sqlite3_stmt* s, int i, const char* t, int len) { return sqlite3_bind_text(s, i, t, len, SQLITE_TRANSIENT); }
EMSCRIPTEN_KEEPALIVE int chronolog_bind_blob(sqlite3_stmt* s, int i, const void* b, int len) { return sqlite3_bind_blob(s, i, b, len, SQLITE_TRANSIENT); }
EMSCRIPTEN_KEEPALIVE int chronolog_column_count(sqlite3_stmt* s) { return sqlite3_column_count(s); }
EMSCRIPTEN_KEEPALIVE const char* chronolog_column_name(sqlite3_stmt* s, int i) { return sqlite3_column_name(s, i); }
EMSCRIPTEN_KEEPALIVE int chronolog_column_type(sqlite3_stmt* s, int i) { return sqlite3_column_type(s, i); }
EMSCRIPTEN_KEEPALIVE double chronolog_column_double(sqlite3_stmt* s, int i) { return sqlite3_column_double(s, i); }
EMSCRIPTEN_KEEPALIVE const char* chronolog_column_text(sqlite3_stmt* s, int i) { return (const char*)sqlite3_column_text(s, i); }
EMSCRIPTEN_KEEPALIVE int chronolog_column_bytes(sqlite3_stmt* s, int i) { return sqlite3_column_bytes(s, i); }
EMSCRIPTEN_KEEPALIVE const void* chronolog_column_blob(sqlite3_stmt* s, int i) { return sqlite3_column_blob(s, i); }

/*
 * Validate that a user-authored RLS SQL expression is a single pure read-only SQL expression
 * using SQLite's own parser in mode=2 (readonly) with zero trailing statements.
 */
EMSCRIPTEN_KEEPALIVE int chronolog_validate_expr(sqlite3* db, const char* testSql) {
  int prev = g_auth_mode;
  g_auth_mode = 2;
  sqlite3_stmt* stmt = NULL;
  const char* tail = NULL;
  int rc = chronolog_prepare(db, testSql, 1, &stmt, &tail);
  if (stmt) sqlite3_finalize(stmt);
  g_auth_mode = prev;
  return rc;
}
