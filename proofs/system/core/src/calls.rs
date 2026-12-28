//! The calls that a run has, and their parameters. A program that names another isn't let in, so whoever checks a program needs this and nothing else of [`crate::host`].

/// The calls a one-shot run has (`wasm-call-types.ts`): each parameter, `i` for an i32 and `I` for an
/// i64. Each returns an i32, except `proc_exit`, which returns nothing.
const CALLS: &[(&str, &[(&str, &str)])] = &[
    ("wasi_snapshot_preview1", &[
        ("args_get", "ii"), ("args_sizes_get", "ii"), ("environ_get", "ii"), ("environ_sizes_get", "ii"),
        ("clock_res_get", "ii"), ("clock_time_get", "iIi"), ("random_get", "ii"), ("poll_oneoff", "iiii"),
        ("proc_exit", "i"), ("proc_raise", "i"), ("sched_yield", ""),
        ("fd_advise", "iIIi"), ("fd_allocate", "iII"), ("fd_close", "i"), ("fd_datasync", "i"), ("fd_fdstat_get", "ii"),
        ("fd_fdstat_set_flags", "ii"), ("fd_filestat_get", "ii"), ("fd_filestat_set_size", "iI"), ("fd_filestat_set_times", "iIIi"),
        ("fd_pread", "iiiIi"), ("fd_prestat_dir_name", "iii"), ("fd_prestat_get", "ii"), ("fd_pwrite", "iiiIi"),
        ("fd_read", "iiii"), ("fd_readdir", "iiiIi"), ("fd_seek", "iIii"), ("fd_sync", "i"), ("fd_tell", "ii"), ("fd_write", "iiii"),
        ("path_create_directory", "iii"), ("path_filestat_get", "iiiii"), ("path_filestat_set_times", "iiiiIIi"),
        ("path_link", "iiiiiii"), ("path_open", "iiiiiIIii"), ("path_readlink", "iiiiii"), ("path_remove_directory", "iii"),
        ("path_rename", "iiiiii"), ("path_symlink", "iiiii"), ("path_unlink_file", "iii"),
        ("sock_accept", "iii"), ("sock_recv", "iiiiii"), ("sock_send", "iiiii"), ("sock_shutdown", "ii"),
    ]),
    ("chronolog_proc", &[
        ("log_query", "iiiiii"), ("sql_query", "iiiiii"), ("sql_exec", "iiii"), ("source_query", "iiiiii"), ("source_push", "iiii"),
        ("user_lookup", "iiiii"), ("topic_write", "iiii"), ("cas_get", "iiii"), ("cas_put", "iiiii"), ("sha256", "iii"), ("sha1", "iii"),
        ("deflate_raw", "iiii"), ("inflate_raw", "iiii"), ("spawn", "iiii"), ("last_out_len", ""), ("read_last_out", "ii"), ("zk_verify", "iiiii"), ("zk_verify_module", "iiiiii"),
    ]),
    ("wasi_ext", &[
        ("pipe", "ii"), ("dup2", "iii"), ("posix_spawn", "iiiiiii"), ("proc_exec", "iiiiii"), ("waitpid", "iii"), ("map_shared", "iiiiI"), ("map_move", "iii"), ("munmap", "ii"),
        ("mprotect", "iii"), ("msync", "iii"), ("sock_open", "iii"), ("sock_pair", "ii"), ("sock_bind", "iii"), ("sock_listen", "ii"), ("sock_accept", "iii"),
        ("sock_connect", "iii"), ("sock_shutdown", "ii"), ("sock_name", "iiiii"), ("sock_send", "iiiiiii"), ("sock_recv", "iiiiiii"), ("sock_send_fds", "iiiiiiiii"), ("sock_recv_fds", "iiiiiiiii"), ("fd_stat", "ii"), ("path_stat", "iiiii"), ("tty_get", "ii"), ("tty_set", "iii"),
        ("sig_next", "i"), ("proc_ids", "i"), ("fork", "ii"), ("setsid", "i"), ("proc_group", "ii"), ("setpgid", "ii"), ("tty_group", "ii"), ("tty_set_group", "ii"), ("tty_info", "ii"), ("tty_size_set", "iii"), ("tty_control", "ii"), ("path_chmod", "iiii"), ("fd_chmod", "ii"), ("path_mkfifo", "iiii"), ("fifo_opened", "i"),
        ("proc_kill", "ii"), ("sig_catch", "iiii"), ("sig_mask", "iiii"), ("sig_state", "i"), ("fd_lock", "ii"), ("fd_flags", "iii"), ("proc_chdir", "iii"), ("proc_getcwd", "iii"), ("proc_umask", "ii"),
        ("watch_open", "ii"), ("watch_add", "iiiiii"), ("watch_remove", "ii"), ("event_open", "iii"), ("sig_open", "iiiii"),
        ("epoll_open", "ii"), ("epoll_ctl", "iiiiii"), ("epoll_wait", "iiiIi"), ("path_hold", "iiiii"),
        ("thread_start", "i"), ("thread_exit", ""), ("thread_interrupt", "i"), ("futex_wait", "iI"), ("futex_wake", "ii"),
    ]),
];

/// The parameters of a call a one-shot run has.
pub fn call_params(module: &str, field: &str) -> Option<&'static str> {
    let (_, calls) = CALLS.iter().find(|(name, _)| *name == module)?;
    calls.iter().find(|(name, _)| *name == field).map(|(_, params)| *params)
}
