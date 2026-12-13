//! The provable `wasi-proc-v3` host: a line-for-line port of the import handlers in
//! `runSingleWasmInstance` (`packages/materializer/src/wasi-proc-v3.ts`) and `WasiExt`
//! (`wasi-ext.ts`) for a run-to-completion process with standard streams and no filesystem.
//!
//! Profile `stdio/v1`: descriptors 0-2 are the standard streams and 3 is the `/` preopen; args,
//! environment, the logical clock, the fuel clock and the intent-seeded random stream behave as in
//! the runtime, including every fuel charge, bounds check and JavaScript conversion that can reach
//! the guest. An import that would read the drive, `/pkg`, `/tmp`, the log or CAS, spawn or poll
//! stops with [`Stop::Unsupported`]: the prover refuses instead of proving a different program.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use sha2::Digest;

pub const HOST_CALL_FUEL: u64 = 1;
pub const HOST_BYTES_PER_FUEL: u64 = 32 * 1024;
pub const MAX_STDIO_BYTES: u64 = 4 * 1024 * 1024;

const ERRNO_SUCCESS: u32 = 0;
const ERRNO_BADF: u32 = 8;
const ERRNO_FAULT: u32 = 21;
const ERRNO_INVAL: u32 = 28;
const ERRNO_NOSYS: u32 = 52;
const ERRNO_NOTTY: u32 = 59;
const FILETYPE_CHARACTER_DEVICE: u8 = 2;
const FILETYPE_DIRECTORY: u8 = 3;
const FILETYPE_REGULAR_FILE: u8 = 4;
const MAX_FDS: i32 = 1024;

/// The engine side of a running instance: linear memory and the injected fuel global.
pub trait Instance {
    fn memory(&mut self) -> &mut [u8];
    fn fuel(&mut self) -> i64;
    fn set_fuel(&mut self, value: i64);
}

/// Why a host call did not return to the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// `proc_exit(code)`.
    Exit(i32),
    /// `FuelExhaustedError` from a host charge.
    FuelExhausted,
    /// The runtime would serve this import from state the `stdio/v1` profile does not model.
    Unsupported(String),
    /// The runtime would throw a host error (an out-of-range pointer), which is not an outcome.
    Fault(String),
}

type HostResult = Result<u32, Stop>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Stdin,
    Stdout,
    Stderr,
    Preopen,
}

struct Description {
    kind: Kind,
    path: &'static str,
    writable: bool,
    append: bool,
    offset: u64,
}

/// What the program saw and produced, in the units the runtime reports.
pub struct Process {
    args: Vec<Vec<u8>>,
    env: Vec<Vec<u8>>,
    stdin: Vec<u8>,
    time_ms: i64,
    intent_id: String,
    pub limit: u64,
    remaining: u64,
    exhausted: bool,
    pub wasm_ops: u64,
    rng_counter: u64,
    descriptions: Vec<Description>,
    fds: BTreeMap<i32, usize>,
    pub stdout: Vec<u8>,
    stdout_total: u64,
    pub stderr: Vec<u8>,
    stderr_total: u64,
    last_out: Vec<u8>,
}

/// Every name the runtime's import objects define for a run (`wasi_snapshot_preview1`,
/// `chronolog_proc`, `wasi_ext`). Any other import fails to link in the runtime.
pub fn runtime_defines(module: &str, field: &str) -> bool {
    match module {
        "wasi_snapshot_preview1" => matches!(field,
            "args_sizes_get" | "args_get" | "environ_sizes_get" | "environ_get" | "clock_res_get" | "clock_time_get"
            | "random_get" | "fd_prestat_get" | "fd_prestat_dir_name" | "fd_fdstat_get" | "fd_fdstat_set_flags"
            | "fd_allocate" | "fd_filestat_get" | "fd_filestat_set_size" | "fd_read" | "fd_pread" | "fd_write"
            | "fd_pwrite" | "fd_seek" | "fd_tell" | "fd_readdir" | "fd_close" | "fd_sync" | "fd_datasync"
            | "fd_advise" | "path_open" | "path_filestat_get" | "path_create_directory" | "path_remove_directory"
            | "path_unlink_file" | "path_rename" | "path_readlink" | "path_symlink" | "path_link"
            | "path_filestat_set_times" | "fd_filestat_set_times" | "poll_oneoff" | "sched_yield" | "sock_accept"
            | "sock_recv" | "sock_send" | "sock_shutdown" | "proc_exit" | "proc_raise"),
        "chronolog_proc" => matches!(field,
            "last_out_len" | "read_last_out" | "sha256" | "sha1" | "deflate_raw" | "inflate_raw" | "cas_get"
            | "cas_put" | "user_lookup" | "topic_write" | "log_query" | "sql_query" | "sql_exec" | "source_query"
            | "source_push" | "spawn"),
        "wasi_ext" => matches!(field,
            "pipe" | "dup2" | "posix_spawn" | "waitpid" | "mmap" | "munmap" | "mprotect" | "msync" | "tty_get"
            | "tty_set" | "sig_next" | "proc_ids" | "sock_open" | "sock_bind" | "sock_connect" | "sock_listen"
            | "sock_accept" | "sock_poll"),
        _ => false,
    }
}

/// The signature (params, results; `i` = i32, `I` = i64) of every import this host implements.
/// The runtime's JavaScript functions accept any signature; a module that declares a different
/// one is refused rather than coerced.
pub fn implemented_signature(module: &str, field: &str) -> Option<(&'static str, &'static str)> {
    Some(match (module, field) {
        ("wasi_snapshot_preview1", f) => match f {
            "args_sizes_get" | "args_get" | "environ_sizes_get" | "environ_get" | "clock_res_get" | "random_get"
            | "fd_prestat_get" | "fd_fdstat_get" | "fd_fdstat_set_flags" | "fd_filestat_get" | "fd_tell" => ("ii", "i"),
            "clock_time_get" => ("iIi", "i"),
            "fd_prestat_dir_name" => ("iii", "i"),
            "fd_allocate" => ("iII", "i"),
            "fd_filestat_set_size" => ("iI", "i"),
            "fd_read" | "fd_write" => ("iiii", "i"),
            "fd_pread" | "fd_pwrite" => ("iiiIi", "i"),
            "fd_seek" => ("iIii", "i"),
            "fd_readdir" => ("iiiIi", "i"),
            "fd_close" | "fd_sync" | "fd_datasync" => ("i", "i"),
            "fd_advise" => ("iIIi", "i"),
            "path_open" => ("iiiiiIIii", "i"),
            "path_filestat_get" => ("iiiii", "i"),
            "path_create_directory" | "path_remove_directory" | "path_unlink_file" => ("iii", "i"),
            "path_rename" => ("iiiiii", "i"),
            "path_readlink" => ("iiiiii", "i"),
            "path_symlink" => ("iiiii", "i"),
            "path_link" => ("iiiiiii", "i"),
            "path_filestat_set_times" => ("iiiiIIi", "i"),
            "fd_filestat_set_times" => ("iIIi", "i"),
            "sched_yield" => ("", "i"),
            "sock_accept" => ("iii", "i"),
            "sock_recv" => ("iiiiii", "i"),
            "sock_send" => ("iiiii", "i"),
            "sock_shutdown" => ("ii", "i"),
            "proc_exit" => ("i", ""),
            "proc_raise" => ("i", "i"),
            _ => return None,
        },
        ("chronolog_proc", "sha256") | ("chronolog_proc", "sha1") => ("iii", "i"),
        ("chronolog_proc", "last_out_len") => ("", "i"),
        ("chronolog_proc", "read_last_out") => ("ii", "i"),
        ("wasi_ext", "dup2") => ("ii", "i"),
        ("wasi_ext", "proc_ids") | ("wasi_ext", "sig_next") => ("i", "i"),
        ("wasi_ext", "tty_get") => ("ii", "i"),
        ("wasi_ext", "tty_set") => ("iii", "i"),
        _ => return None,
    })
}

fn fault<T>(what: &str) -> Result<T, Stop> {
    Err(Stop::Fault(String::from(what)))
}

fn unsupported<T>(what: &str) -> Result<T, Stop> {
    Err(Stop::Unsupported(String::from(what)))
}

// DataView and TypedArray accessors: an index past the end throws a RangeError.
fn set_u8(mem: &mut [u8], ptr: u64, v: u8) -> Result<(), Stop> {
    if ptr + 1 > mem.len() as u64 {
        return fault("RangeError: DataView offset");
    }
    mem[ptr as usize] = v;
    Ok(())
}
fn set_u16(mem: &mut [u8], ptr: u64, v: u16) -> Result<(), Stop> {
    if ptr + 2 > mem.len() as u64 {
        return fault("RangeError: DataView offset");
    }
    mem[ptr as usize..ptr as usize + 2].copy_from_slice(&v.to_le_bytes());
    Ok(())
}
fn set_u32(mem: &mut [u8], ptr: u64, v: u32) -> Result<(), Stop> {
    if ptr + 4 > mem.len() as u64 {
        return fault("RangeError: DataView offset");
    }
    mem[ptr as usize..ptr as usize + 4].copy_from_slice(&v.to_le_bytes());
    Ok(())
}
fn get_u32(mem: &[u8], ptr: u64) -> Result<u32, Stop> {
    if ptr + 4 > mem.len() as u64 {
        return fault("RangeError: DataView offset");
    }
    let mut b = [0u8; 4];
    b.copy_from_slice(&mem[ptr as usize..ptr as usize + 4]);
    Ok(u32::from_le_bytes(b))
}
fn set_u64(mem: &mut [u8], ptr: u64, v: u64) -> Result<(), Stop> {
    if ptr + 8 > mem.len() as u64 {
        return fault("RangeError: DataView offset");
    }
    mem[ptr as usize..ptr as usize + 8].copy_from_slice(&v.to_le_bytes());
    Ok(())
}
/// `Uint8Array.prototype.set(src, offset)`.
fn set_bytes(mem: &mut [u8], src: &[u8], ptr: u64) -> Result<(), Stop> {
    if src.len() as u64 + ptr > mem.len() as u64 {
        return fault("RangeError: offset is out of bounds");
    }
    mem[ptr as usize..ptr as usize + src.len()].copy_from_slice(src);
    Ok(())
}
/// `u8().subarray(ptr >>> 0, (ptr >>> 0) + (len >>> 0))`: clamped, never throws.
fn read_mem(mem: &[u8], ptr: u32, len: u32) -> &[u8] {
    let size = mem.len() as u64;
    let start = u64::from(ptr).min(size);
    let end = (u64::from(ptr) + u64::from(len)).min(size).max(start);
    &mem[start as usize..end as usize]
}

/// `deterministicRandomBytes(intentId, counter, len)`.
pub fn deterministic_random_bytes(intent_id: &str, counter: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut block = counter;
    while out.len() < len {
        let mut h = sha2::Sha256::new();
        h.update(intent_id.as_bytes());
        h.update([0u8]);
        let mut digits = [0u8; 20];
        let mut n = block;
        let mut i = digits.len();
        loop {
            i -= 1;
            digits[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        h.update(&digits[i..]);
        let digest: [u8; 32] = h.finalize().into();
        block += 1;
        let take = digest.len().min(len - out.len());
        out.extend_from_slice(&digest[..take]);
    }
    out
}

fn hex_ascii(bytes: &[u8]) -> Vec<u8> {
    crate::cas::hex(bytes).into_bytes()
}

impl Process {
    pub fn new(inv: &crate::statement::Invocation) -> Self {
        let mut fds = BTreeMap::new();
        let descriptions = alloc::vec![
            Description { kind: Kind::Stdin, path: "/dev/stdin", writable: false, append: false, offset: 0 },
            Description { kind: Kind::Stdout, path: "/dev/stdout", writable: true, append: true, offset: 0 },
            Description { kind: Kind::Stderr, path: "/dev/stderr", writable: true, append: true, offset: 0 },
            Description { kind: Kind::Preopen, path: "/", writable: true, append: false, offset: 0 },
        ];
        for fd in 0..4 {
            fds.insert(fd, fd as usize);
        }
        Process {
            args: inv.args.iter().map(|a| a.as_bytes().to_vec()).collect(),
            env: inv.env_list().into_iter().map(String::into_bytes).collect(),
            stdin: inv.stdin.clone(),
            time_ms: inv.time_ms,
            intent_id: inv.intent_id.clone(),
            limit: inv.max_fuel,
            remaining: inv.max_fuel,
            exhausted: false,
            wasm_ops: 0,
            rng_counter: 0,
            descriptions,
            fds,
            stdout: Vec::new(),
            stdout_total: 0,
            stderr: Vec::new(),
            stderr_total: 0,
            last_out: Vec::new(),
        }
    }

    pub fn used(&self) -> u64 {
        self.limit - self.remaining
    }
    pub fn remaining(&self) -> u64 {
        self.remaining
    }

    /// `FuelMeter.chargeResource('wasmOps', delta)`.
    fn charge_ops(&mut self, delta: u64) -> Result<(), Stop> {
        if self.exhausted {
            return Err(Stop::FuelExhausted);
        }
        self.wasm_ops += delta;
        if delta > self.remaining {
            self.remaining = 0;
            self.exhausted = true;
            return Err(Stop::FuelExhausted);
        }
        self.remaining -= delta;
        Ok(())
    }
    /// `FuelMeter.charge(units)`.
    fn charge(&mut self, units: u64) -> Result<(), Stop> {
        if self.exhausted {
            return Err(Stop::FuelExhausted);
        }
        if units > self.remaining {
            self.remaining = 0;
            self.exhausted = true;
            return Err(Stop::FuelExhausted);
        }
        self.remaining -= units;
        Ok(())
    }
    /// `syncFuelFromWasm`: settle the instructions the guest metered since the last host call.
    pub fn sync_from(&mut self, inst: &mut dyn Instance) -> Result<(), Stop> {
        let rem = inst.fuel();
        let cap = self.remaining as i64;
        if rem < cap {
            self.charge_ops((cap as i128 - rem as i128) as u64)?;
        }
        Ok(())
    }
    /// `syncFuelToWasm`.
    pub fn sync_to(&mut self, inst: &mut dyn Instance) {
        inst.set_fuel(self.remaining as i64);
    }
    fn charge_host(&mut self, inst: &mut dyn Instance, bytes: u64) -> Result<(), Stop> {
        self.sync_from(inst)?;
        let extra = if bytes > 0 { HOST_CALL_FUEL + bytes / HOST_BYTES_PER_FUEL } else { 0 };
        self.charge(HOST_CALL_FUEL + extra)?;
        self.sync_to(inst);
        Ok(())
    }

    fn entry(&self, fd: i32) -> Option<&Description> {
        self.fds.get(&fd).map(|&i| &self.descriptions[i])
    }

    fn output(&mut self, stdout: bool, chunk: &[u8]) {
        let (buf, total) = if stdout { (&mut self.stdout, &mut self.stdout_total) } else { (&mut self.stderr, &mut self.stderr_total) };
        if *total + chunk.len() as u64 <= MAX_STDIO_BYTES {
            buf.extend_from_slice(chunk);
        }
        *total += chunk.len() as u64;
    }

    /// Call one import. `args` hold the raw bits of each parameter (i32 zero-extended).
    pub fn call(&mut self, inst: &mut dyn Instance, module: &str, field: &str, args: &[u64]) -> HostResult {
        let a = |i: usize| args.get(i).copied().unwrap_or(0);
        let u = |i: usize| a(i) as u32; // `x >>> 0`
        let s = |i: usize| a(i) as u32 as i32; // a JavaScript number from an i32
        let big = |i: usize| a(i) as i64; // a BigInt from an i64
        match (module, field) {
            ("wasi_snapshot_preview1", "args_sizes_get") | ("wasi_snapshot_preview1", "environ_sizes_get") => {
                self.charge_host(inst, 0)?;
                let list = if field == "args_sizes_get" { &self.args } else { &self.env };
                let count = list.len() as u32;
                let size: u64 = list.iter().map(|b| b.len() as u64 + 1).sum();
                let mem = inst.memory();
                set_u32(mem, u64::from(u(0)), count)?;
                set_u32(mem, u64::from(u(1)), size as u32)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "args_get") | ("wasi_snapshot_preview1", "environ_get") => {
                self.charge_host(inst, 0)?;
                let list = if field == "args_get" { &self.args } else { &self.env };
                let mem = inst.memory();
                let mut ptr = u64::from(u(1));
                for (i, item) in list.iter().enumerate() {
                    set_u32(mem, u64::from(u(0)) + i as u64 * 4, ptr as u32)?;
                    set_bytes(mem, item, ptr)?;
                    let nul = ptr + item.len() as u64;
                    if nul < mem.len() as u64 {
                        mem[nul as usize] = 0;
                    }
                    ptr += item.len() as u64 + 1;
                }
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "clock_res_get") => {
                self.charge_host(inst, 0)?;
                set_u64(inst.memory(), u64::from(u(1)), 1_000_000)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "clock_time_get") => {
                self.charge_host(inst, 0)?;
                let ns = if s(0) == 0 { self.time_ms.wrapping_mul(1_000_000) as u64 } else { self.used().wrapping_mul(1_000) };
                set_u64(inst.memory(), u64::from(u(2)), ns)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "random_get") => {
                let n = u(1);
                self.charge_host(inst, u64::from(n))?;
                if u64::from(u(0)) + u64::from(n) > inst.memory().len() as u64 {
                    return fault("RangeError: offset is out of bounds");
                }
                let bytes = deterministic_random_bytes(&self.intent_id, self.rng_counter, n as usize);
                self.rng_counter += 1;
                set_bytes(inst.memory(), &bytes, u64::from(u(0)))?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_prestat_get") => {
                self.charge_host(inst, 0)?;
                let Some(e) = self.entry(s(0)) else { return Ok(ERRNO_BADF) };
                if e.kind != Kind::Preopen {
                    return Ok(ERRNO_BADF);
                }
                let len = e.path.len() as u32;
                let mem = inst.memory();
                set_u8(mem, u64::from(u(1)), 0)?;
                set_u32(mem, u64::from(u(1)) + 4, len)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_prestat_dir_name") => {
                self.charge_host(inst, 0)?;
                let Some(e) = self.entry(s(0)) else { return Ok(ERRNO_BADF) };
                if e.kind != Kind::Preopen {
                    return Ok(ERRNO_BADF);
                }
                let path = e.path.as_bytes();
                let n = (u(2) as usize).min(path.len());
                set_bytes(inst.memory(), &path[..n], u64::from(u(1)))?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_fdstat_get") => {
                self.charge_host(inst, 0)?;
                let Some(e) = self.entry(s(0)) else { return Ok(ERRNO_BADF) };
                let append = u16::from(e.append);
                let ft = match e.kind {
                    Kind::Stdin | Kind::Stdout | Kind::Stderr => FILETYPE_CHARACTER_DEVICE,
                    Kind::Preopen => FILETYPE_DIRECTORY,
                };
                let p = u64::from(u(1));
                let mem = inst.memory();
                set_u8(mem, p, ft)?;
                set_u16(mem, p + 2, append)?;
                set_u64(mem, p + 8, 0x1fff_ffff)?;
                set_u64(mem, p + 16, 0x1fff_ffff)?;
                let _ = FILETYPE_REGULAR_FILE;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_fdstat_set_flags") => {
                self.charge_host(inst, 0)?;
                if self.entry(s(0)).is_none() {
                    return Ok(ERRNO_BADF);
                }
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_allocate")
            | ("wasi_snapshot_preview1", "fd_filestat_set_size")
            | ("wasi_snapshot_preview1", "fd_seek")
            | ("wasi_snapshot_preview1", "fd_tell") => {
                // Only regular files support these; this profile opens none.
                self.charge_host(inst, 0)?;
                Ok(ERRNO_BADF)
            }
            ("wasi_snapshot_preview1", "fd_filestat_get") => {
                self.charge_host(inst, 0)?;
                if self.entry(s(0)).is_none() {
                    return Ok(ERRNO_BADF);
                }
                unsupported("wasi_snapshot_preview1.fd_filestat_get (drive stat)")
            }
            ("wasi_snapshot_preview1", "fd_read") => {
                let fd = s(0);
                let Some(&index) = self.fds.get(&fd) else { return Ok(ERRNO_BADF) };
                if self.descriptions[index].kind != Kind::Stdin {
                    return Ok(ERRNO_BADF);
                }
                let mut total: u64 = 0;
                {
                    let mem = inst.memory();
                    for i in 0..u64::from(u(2)) {
                        let base = u64::from(get_u32(mem, u64::from(u(1)) + i * 8)?);
                        let len = u64::from(get_u32(mem, u64::from(u(1)) + i * 8 + 4)?);
                        let offset = self.descriptions[index].offset;
                        let avail = (self.stdin.len() as u64).saturating_sub(offset);
                        let take = len.min(avail);
                        if take > 0 {
                            if base + take > mem.len() as u64 {
                                return Ok(ERRNO_INVAL);
                            }
                            mem[base as usize..(base + take) as usize]
                                .copy_from_slice(&self.stdin[offset as usize..(offset + take) as usize]);
                            self.descriptions[index].offset += take;
                            total += take;
                        }
                    }
                }
                self.charge_host(inst, total)?;
                set_u32(inst.memory(), u64::from(u(3)), total as u32)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_pread")
            | ("wasi_snapshot_preview1", "fd_pwrite") => Ok(ERRNO_BADF),
            ("wasi_snapshot_preview1", "fd_write") => {
                let fd = s(0);
                let Some(&index) = self.fds.get(&fd) else { return Ok(ERRNO_BADF) };
                if !self.descriptions[index].writable {
                    return Ok(ERRNO_BADF);
                }
                let kind = self.descriptions[index].kind;
                let mut total: u64 = 0;
                let mut chunks: Vec<Vec<u8>> = Vec::new();
                {
                    let mem = inst.memory();
                    for i in 0..u64::from(u(2)) {
                        let base = u64::from(get_u32(mem, u64::from(u(1)) + i * 8)?);
                        let len = u64::from(get_u32(mem, u64::from(u(1)) + i * 8 + 4)?);
                        if base + len > mem.len() as u64 {
                            for c in chunks {
                                self.output(kind == Kind::Stdout, &c);
                            }
                            return Ok(ERRNO_INVAL);
                        }
                        if len == 0 {
                            continue;
                        }
                        if kind == Kind::Stdout || kind == Kind::Stderr {
                            chunks.push(mem[base as usize..(base + len) as usize].to_vec());
                        }
                        total += len;
                    }
                }
                for c in chunks {
                    self.output(kind == Kind::Stdout, &c);
                }
                self.charge_host(inst, total)?;
                set_u32(inst.memory(), u64::from(u(3)), total as u32)?;
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_snapshot_preview1", "fd_readdir") => {
                let Some(e) = self.entry(s(0)) else { return Ok(ERRNO_BADF) };
                if e.kind != Kind::Preopen {
                    return Ok(ERRNO_BADF);
                }
                if big(3) < 0 {
                    return Ok(ERRNO_INVAL);
                }
                unsupported("wasi_snapshot_preview1.fd_readdir (drive listing)")
            }
            ("wasi_snapshot_preview1", "fd_close") => {
                self.charge_host(inst, 0)?;
                Ok(if self.fds.remove(&s(0)).is_some() { ERRNO_SUCCESS } else { ERRNO_BADF })
            }
            ("wasi_snapshot_preview1", "fd_sync")
            | ("wasi_snapshot_preview1", "fd_datasync")
            | ("wasi_snapshot_preview1", "fd_advise")
            | ("wasi_snapshot_preview1", "path_filestat_set_times")
            | ("wasi_snapshot_preview1", "fd_filestat_set_times")
            | ("wasi_snapshot_preview1", "sched_yield") => Ok(ERRNO_SUCCESS),
            ("wasi_snapshot_preview1", "path_symlink")
            | ("wasi_snapshot_preview1", "path_link")
            | ("wasi_snapshot_preview1", "sock_accept")
            | ("wasi_snapshot_preview1", "sock_recv")
            | ("wasi_snapshot_preview1", "sock_send")
            | ("wasi_snapshot_preview1", "sock_shutdown")
            | ("wasi_snapshot_preview1", "proc_raise") => Ok(ERRNO_NOSYS),
            ("wasi_snapshot_preview1", "path_open")
            | ("wasi_snapshot_preview1", "path_filestat_get")
            | ("wasi_snapshot_preview1", "path_create_directory")
            | ("wasi_snapshot_preview1", "path_remove_directory")
            | ("wasi_snapshot_preview1", "path_unlink_file")
            | ("wasi_snapshot_preview1", "path_readlink") => {
                // chargeHost(pathLen) precedes resolveRel, which fails for a non-directory fd.
                let path_len = if field == "path_open" || field == "path_filestat_get" { u(3) } else { u(2) };
                self.charge_host(inst, u64::from(path_len))?;
                match self.entry(s(0)) {
                    Some(e) if e.kind == Kind::Preopen => Err(Stop::Unsupported(alloc::format!("wasi_snapshot_preview1.{field} (drive path)"))),
                    _ => Ok(ERRNO_INVAL),
                }
            }
            ("wasi_snapshot_preview1", "path_rename") => {
                self.charge_host(inst, u64::from(u(2)) + u64::from(u(5)))?;
                let dir = |fd: i32| matches!(self.entry(fd), Some(e) if e.kind == Kind::Preopen);
                if !dir(s(0)) && !dir(s(3)) {
                    return Ok(ERRNO_INVAL);
                }
                unsupported("wasi_snapshot_preview1.path_rename (drive path)")
            }
            ("wasi_snapshot_preview1", "proc_exit") => {
                self.sync_from(inst)?;
                Err(Stop::Exit(s(0)))
            }
            ("chronolog_proc", "sha256") | ("chronolog_proc", "sha1") => {
                let data = read_mem(inst.memory(), u(0), u(1)).to_vec();
                self.charge_host(inst, data.len() as u64)?;
                let hex = if field == "sha256" {
                    hex_ascii(&sha2::Sha256::digest(&data))
                } else {
                    hex_ascii(&sha1::Sha1::digest(&data))
                };
                let n = hex.len() as u32;
                set_bytes(inst.memory(), &hex, u64::from(u(2)))?;
                Ok(n)
            }
            ("chronolog_proc", "last_out_len") => Ok(self.last_out.len() as u32),
            ("chronolog_proc", "read_last_out") => {
                let n = self.last_out.len().min(u(1) as usize);
                self.charge_host(inst, n as u64)?;
                if n > 0 {
                    let out = self.last_out[..n].to_vec();
                    set_bytes(inst.memory(), &out, u64::from(u(0)))?;
                }
                Ok(n as u32)
            }
            ("wasi_ext", "dup2") => {
                self.charge_host(inst, 0)?;
                let (from, to) = (s(0), s(1));
                let Some(&file) = self.fds.get(&from) else { return Ok(ERRNO_BADF) };
                if !(0..MAX_FDS).contains(&to) {
                    return Ok(ERRNO_BADF);
                }
                if from != to {
                    self.fds.insert(to, file);
                }
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_ext", "proc_ids") | ("wasi_ext", "sig_next") => {
                self.charge_host(inst, 0)?;
                let len = if field == "proc_ids" { 8 } else { 4 };
                let mem = inst.memory();
                if u64::from(u(0)) + len > mem.len() as u64 {
                    return Ok(ERRNO_FAULT);
                }
                if field == "proc_ids" {
                    set_u32(mem, u64::from(u(0)), 1)?;
                    set_u32(mem, u64::from(u(0)) + 4, 0)?;
                } else {
                    set_u32(mem, u64::from(u(0)), 0)?;
                }
                Ok(ERRNO_SUCCESS)
            }
            ("wasi_ext", "tty_get") | ("wasi_ext", "tty_set") => {
                self.charge_host(inst, 0)?;
                Ok(if self.fds.contains_key(&s(0)) { ERRNO_NOTTY } else { ERRNO_BADF })
            }
            _ if runtime_defines(module, field) => Err(Stop::Unsupported(alloc::format!("{module}.{field}"))),
            _ => Err(Stop::Fault(alloc::format!("LinkError: {module}.{field}"))),
        }
    }

    /// The runtime caps captured output at `MAX_STDIO_BYTES` and then decodes it as UTF-8.
    pub fn stdout_text(&self) -> Option<&str> {
        core::str::from_utf8(&self.stdout).ok()
    }
    pub fn stderr_text(&self) -> Option<&str> {
        core::str::from_utf8(&self.stderr).ok()
    }
}
