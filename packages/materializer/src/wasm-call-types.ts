import { skipValType } from './wasm-compile-budget.js'
import { WasmModuleRejectedError, WasmReader } from './wasm-reader.js'

const I32 = 0x7f, I64 = 0x7e, F32 = 0x7d, F64 = 0x7c, V128 = 0x7b

interface FunctionType { readonly params: Uint8Array; readonly results: Uint8Array }

/** The functions a module imports with the types it declares for them, and the type of its export `start`. */
export interface DeclaredCalls {
  readonly imports: readonly (FunctionType & { readonly module: string; readonly name: string })[]
  readonly start?: FunctionType
  /** The memories and tables it exports, as `memory name` and `table name`. */
  readonly holds: ReadonlySet<string>
}

/** Reads `DeclaredCalls` from a valid module: engines tell the names, not the types. */
export function declaredCalls(bytes: Uint8Array, start: string): DeclaredCalls {
  const r = new WasmReader(bytes)
  const types: FunctionType[] = [], functions: number[] = []
  const imports: (FunctionType & { module: string; name: string })[] = []
  const holds = new Set<string>()
  let exported: number | undefined
  const vector = (): Uint8Array => {
    // A type of several bytes is a reference: its first byte says so
    return Uint8Array.from({ length: r.u32() }, () => {
      const first = r.pos
      skipValType(r)
      return bytes[first]!
    })
  }
  const type = (index: number | undefined): FunctionType => {
    const found = index === undefined ? undefined : types[index]
    if (found === undefined) throw new WasmModuleRejectedError('type_index')
    return found
  }
  const limits = (): void => { if ((r.byte() & 1) !== 0) r.u32(); r.u32() }
  r.pos = 8
  while (!r.done) {
    const id = r.byte(), size = r.u32(), end = r.pos + size
    if (id === 1) {
      for (let n = r.u32(); n > 0; n--) {
        if (r.byte() !== 0x60) throw new WasmModuleRejectedError('non_func_type')
        types.push({ params: vector(), results: vector() })
      }
    } else if (id === 2) {
      for (let n = r.u32(); n > 0; n--) {
        const module = r.name(), name = r.name(), kind = r.byte()
        if (kind === 0) {
          const index = r.u32()
          functions.push(index)
          imports.push({ module, name, ...type(index) })
        } else if (kind === 1) { skipValType(r); limits() }
        else if (kind === 2) limits()
        else { skipValType(r); r.byte() }
      }
    } else if (id === 3) {
      for (let n = r.u32(); n > 0; n--) functions.push(r.u32())
    } else if (id === 7) {
      for (let n = r.u32(); n > 0; n--) {
        const name = r.name(), kind = r.byte(), index = r.u32()
        if (kind === 0 && name === start) exported = index
        else if (kind === 1 || kind === 2) holds.add(`${kind === 1 ? 'table' : 'memory'} ${name}`)
      }
    }
    r.pos = end
  }
  return { imports, holds, ...(exported === undefined ? {} : { start: type(functions[exported]) }) }
}

/** How a program runs, and with that which calls it is offered. */
export type CallHost = 'one-shot' | 'resident'

/**
 * Every call a program may import: its parameters, `i` for an i32 and `I` for an i64. Each returns an
 * i32, except `proc_exit`, which returns nothing. This table alone decides what is offered; that the
 * hosts have exactly these calls is tested (wasm-call-types.test.ts).
 */
const CALLS: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  wasi_snapshot_preview1: {
    args_get: 'ii', args_sizes_get: 'ii', environ_get: 'ii', environ_sizes_get: 'ii',
    clock_res_get: 'ii', clock_time_get: 'iIi', random_get: 'ii', poll_oneoff: 'iiii',
    proc_exit: 'i', proc_raise: 'i', sched_yield: '',
    fd_advise: 'iIIi', fd_allocate: 'iII', fd_close: 'i', fd_datasync: 'i', fd_fdstat_get: 'ii', fd_fdstat_set_flags: 'ii',
    fd_filestat_get: 'ii', fd_filestat_set_size: 'iI', fd_filestat_set_times: 'iIIi',
    fd_pread: 'iiiIi', fd_prestat_dir_name: 'iii', fd_prestat_get: 'ii', fd_pwrite: 'iiiIi',
    fd_read: 'iiii', fd_readdir: 'iiiIi', fd_seek: 'iIii', fd_sync: 'i', fd_tell: 'ii', fd_write: 'iiii',
    path_create_directory: 'iii', path_filestat_get: 'iiiii', path_filestat_set_times: 'iiiiIIi', path_link: 'iiiiiii',
    path_open: 'iiiiiIIii', path_readlink: 'iiiiii', path_remove_directory: 'iii', path_rename: 'iiiiii',
    path_symlink: 'iiiii', path_unlink_file: 'iii',
    sock_accept: 'iii', sock_recv: 'iiiiii', sock_send: 'iiiii', sock_shutdown: 'ii',
  },
  chronolog_proc: {
    log_query: 'iiiiii', sql_query: 'iiiiii', sql_exec: 'iiii', source_query: 'iiiiii', source_push: 'iiii',
    user_lookup: 'iiiii', topic_write: 'iiii', cas_get: 'iiii', cas_put: 'iiiii', sha256: 'iii', sha1: 'iii',
    deflate_raw: 'iiii', inflate_raw: 'iiii', spawn: 'iiii', last_out_len: '', read_last_out: 'ii', zk_verify: 'iiiii', zk_verify_module: 'iiiiii',
    poll_event: 'ii', await_input: 'i', await_http: 'ii', tty_size: '', present_frame: 'ii',
  },
  wasi_ext: {
    pipe: 'ii', dup2: 'iii', posix_spawn: 'iiiiiii', proc_exec: 'iiiiii', waitpid: 'iii', map_shared: 'iiiiI', map_move: 'iii', munmap: 'ii', mprotect: 'iii', msync: 'iii',
    sock_open: 'iii', sock_pair: 'ii', sock_bind: 'iii', sock_listen: 'ii', sock_accept: 'iii', sock_connect: 'iii', sock_shutdown: 'ii', sock_name: 'iiiii', sock_send: 'iiiiiii', sock_recv: 'iiiiiii', sock_send_fds: 'iiiiiiiii', sock_recv_fds: 'iiiiiiiii',
    fd_stat: 'ii', path_stat: 'iiiii', tty_get: 'ii', tty_set: 'iii', sig_next: 'i', proc_ids: 'i', setsid: 'i', proc_group: 'ii', setpgid: 'ii', tty_group: 'ii', tty_set_group: 'ii', tty_info: 'ii', tty_size_set: 'iii', tty_control: 'ii', watch_open: 'ii', watch_add: 'iiiiii', watch_remove: 'ii',
    event_open: 'iii', sig_open: 'iiiii', epoll_open: 'ii', epoll_ctl: 'iiiiii', epoll_wait: 'iiiIi',
    path_hold: 'iiiii', fork: 'ii', path_chmod: 'iiii', fd_chmod: 'ii', path_mkfifo: 'iiii', fifo_opened: 'i', proc_kill: 'ii', sig_catch: 'iiii', sig_mask: 'iiii', sig_state: 'i', fd_lock: 'ii', fd_flags: 'iii', proc_chdir: 'iii', proc_getcwd: 'iii', proc_umask: 'ii',
    thread_start: 'i', thread_exit: '', thread_interrupt: 'i', futex_wait: 'iI', futex_wake: 'ii',
  },
}
/** The calls only one of the hosts has. */
const ONLY: Readonly<Record<CallHost, ReadonlySet<string>>> = {
  'one-shot': new Set(),
  resident: new Set(['poll_event', 'await_input', 'await_http', 'tty_size', 'present_frame'].map(name => `chronolog_proc.${name}`)),
}

/** Whether `module` is one whose calls this table has. */
export const offersModule = (module: string): boolean => Object.hasOwn(CALLS, module)

/** The parameters of the call `module.name`, as in the table. */
export const callParams = (module: string, name: string): string | undefined => offersModule(module) && Object.hasOwn(CALLS[module]!, name) ? CALLS[module]![name] : undefined

/** Whether a host has the call `name` (`module.name`): what a package needs of the runtime can be asked before it is installed. */
export function offersCall(name: string): boolean {
  const dot = name.indexOf('.')
  return offersModule(name.slice(0, dot)) && Object.hasOwn(CALLS[name.slice(0, dot)]!, name.slice(dot + 1))
}

/** The calls `host` has, as `module.name` with their parameters. */
export function offeredCalls(host: CallHost): readonly { readonly module: string; readonly name: string; readonly params: string }[] {
  const others = ONLY[host === 'one-shot' ? 'resident' : 'one-shot']
  return Object.entries(CALLS).flatMap(([module, calls]) => Object.entries(calls)
    .filter(([name]) => !others.has(`${module}.${name}`)).map(([name, params]) => ({ module, name, params })))
}

/**
 * Refuses the calls a program imports that `host` does not have, or has with another type. The answer
 * is the module's: an engine would refuse the one in its own words and take the other as it is.
 * A `dynamic` main links all of libc, so a WASI function no host has answers ENOSYS there
 * (`completeWasiImports`); its `env` calls the instrumentation has checked. It has to export the memory
 * and the table it shares with its libraries.
 */
export function assertCallsOffered(calls: Pick<DeclaredCalls, 'imports' | 'holds'>, host: CallHost, dynamic: boolean): void {
  if (dynamic && !(calls.holds.has('memory memory') && calls.holds.has('table __indirect_function_table'))) throw new WasmModuleRejectedError('dynamic_exports')
  const others = ONLY[host === 'one-shot' ? 'resident' : 'one-shot']
  for (const { module, name, params, results } of calls.imports) {
    if (dynamic && module === 'env') continue
    const known = Object.hasOwn(CALLS, module) ? CALLS[module]! : undefined
    if (known === undefined || !Object.hasOwn(known, name) || others.has(`${module}.${name}`)) {
      if (dynamic && module === 'wasi_snapshot_preview1') continue
      throw new WasmModuleRejectedError(`import_missing:${module}.${name}`)
    }
    const expected = known[name]!
    const fits = params.length === expected.length && params.every((t, i) => t === (expected[i] === 'I' ? I64 : I32)) &&
      (name === 'proc_exit' ? results.length === 0 : results.length === 1 && results[0] === I32)
    if (!fits) throw new WasmModuleRejectedError(`import_type:${module}.${name}`)
  }
}

/** Whether a program starts with a floating-point number: a host passes nothing, a NaN whose bits the engine chooses. */
export function startsWithFloat(program: Uint8Array): boolean {
  try {
    return declaredCalls(program, '_start').start?.params.some(t => t === F32 || t === F64) === true
  } catch (error) {
    if (error instanceof WasmModuleRejectedError) return false
    throw error
  }
}

/** Whether a host can call a start function of this type: it passes nothing, which is 0 for a number and nothing for an i64. */
export function startFits(type: FunctionType): boolean {
  return type.params.every(t => t === I32 || t === F32 || t === F64) && type.results.every(t => t !== V128)
}
