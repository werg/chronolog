//! `tool <command> [args] [;; <command> [args]]...`: one process exercising the `posix/v1`
//! profile. Drive commands read and write `/mnt` and `/tmp`; `pipe` runs a two-stage pipeline of
//! `/pkg/tool` children over `wasi_ext` pipes; `spawn` runs a child through
//! `chronolog_proc.spawn`; `log`, `sql`, `user` and `stage` use the recorded-read and staged-write
//! imports. Every command prints what it observed; the first failure exits with status 1.
use std::fs;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::time::UNIX_EPOCH;

#[link(wasm_import_module = "chronolog_proc")]
extern "C" {
    fn spawn(req: *const u8, req_len: u32, out: *mut u8, cap: u32) -> i32;
    fn log_query(topic: *const u8, topic_len: u32, query: *const u8, query_len: u32, out: *mut u8, cap: u32) -> i32;
    fn sql_query(topic: *const u8, topic_len: u32, req: *const u8, req_len: u32, out: *mut u8, cap: u32) -> i32;
    fn user_lookup(name: *const u8, name_len: u32, uid: i32, out: *mut u8, cap: u32) -> i32;
    fn topic_write(topic: *const u8, topic_len: u32, req: *const u8, req_len: u32) -> i32;
    fn read_last_out(out: *mut u8, cap: u32) -> i32;
}

#[link(wasm_import_module = "wasi_ext")]
extern "C" {
    fn pipe(fds: *mut u32) -> i32;
    fn posix_spawn(path: *const u8, path_len: u32, argv: *const u8, argv_len: u32, actions: *const i32, count: u32, pid: *mut u32) -> i32;
    fn waitpid(pid: u32, status: *mut u32, options: u32) -> i32;
}

#[link(wasm_import_module = "wasi_snapshot_preview1")]
extern "C" {
    fn fd_close(fd: u32) -> u16;
}

/// Read a host answer of any size: the import returns the full length and keeps the bytes.
fn answer(n: i32, buf: &[u8]) -> String {
    if n < 0 {
        return format!("rc={n}");
    }
    let n = n as usize;
    if n <= buf.len() {
        return String::from_utf8_lossy(&buf[..n]).into_owned();
    }
    let mut big = vec![0u8; n];
    let got = unsafe { read_last_out(big.as_mut_ptr(), n as u32) };
    String::from_utf8_lossy(&big[..got as usize]).into_owned()
}

fn spawn_child(argv: &[&str], actions: &[[i32; 3]]) -> Result<u32, String> {
    let path = b"/pkg/tool";
    let mut args = Vec::new();
    for a in argv {
        args.extend_from_slice(a.as_bytes());
        args.push(0);
    }
    let mut pid = 0u32;
    let rc = unsafe { posix_spawn(path.as_ptr(), path.len() as u32, args.as_ptr(), args.len() as u32, actions.as_ptr().cast(), actions.len() as u32, &mut pid) };
    if rc != 0 {
        return Err(format!("posix_spawn errno {rc}"));
    }
    Ok(pid)
}

fn wait(pid: u32) -> Result<u32, String> {
    let mut status = 0u32;
    let rc = unsafe { waitpid(pid, &mut status, 0) };
    if rc != 0 {
        return Err(format!("waitpid errno {rc}"));
    }
    Ok(status >> 8)
}

fn new_pipe() -> Result<(u32, u32), String> {
    let mut fds = [0u32; 2];
    let rc = unsafe { pipe(fds.as_mut_ptr()) };
    if rc != 0 {
        return Err(format!("pipe errno {rc}"));
    }
    Ok((fds[0], fds[1]))
}

fn run(cmd: &[&str], out: &mut impl Write) -> Result<(), String> {
    let e = |err: std::io::Error| err.to_string();
    let arg = |i: usize| cmd.get(i).copied().ok_or_else(|| format!("{}: missing argument", cmd[0]));
    match cmd[0] {
        "cat" => {
            for p in &cmd[1..] {
                let text = fs::read_to_string(p).map_err(|err| format!("{p}: {err}"))?;
                write!(out, "{text}").map_err(e)?;
            }
        }
        "ls" => {
            let dir = arg(1)?;
            let mut items: Vec<(String, fs::Metadata)> = fs::read_dir(dir)
                .map_err(|err| format!("{dir}: {err}"))?
                .map(|d| {
                    let d = d.map_err(e)?;
                    Ok((d.file_name().to_string_lossy().into_owned(), d.metadata().map_err(e)?))
                })
                .collect::<Result<_, String>>()?;
            items.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, m) in items {
                let kind = if m.is_dir() { 'd' } else if m.is_symlink() { 'l' } else { '-' };
                let mtime = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis());
                writeln!(out, "{kind} {:>6} {mtime} {name}", m.len()).map_err(e)?;
            }
        }
        "stat" => {
            let p = arg(1)?;
            match fs::metadata(p) {
                Ok(m) => writeln!(out, "{p}: dir={} size={} mtime={}", m.is_dir(), m.len(),
                    m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis())).map_err(e)?,
                Err(err) => writeln!(out, "{p}: {err}").map_err(e)?,
            }
        }
        "write" => fs::write(arg(1)?, arg(2)?).map_err(|err| format!("{}: {err}", cmd[1]))?,
        "append" => {
            let mut f = fs::OpenOptions::new().append(true).create(true).open(arg(1)?).map_err(e)?;
            f.write_all(arg(2)?.as_bytes()).map_err(e)?;
        }
        "rm" => fs::remove_file(arg(1)?).map_err(|err| format!("{}: {err}", cmd[1]))?,
        "rmdir" => fs::remove_dir(arg(1)?).map_err(|err| format!("{}: {err}", cmd[1]))?,
        "mkdir" => fs::create_dir_all(arg(1)?).map_err(|err| format!("{}: {err}", cmd[1]))?,
        "mv" => fs::rename(arg(1)?, arg(2)?).map_err(|err| format!("{}: {err}", cmd[1]))?,
        "echo" => writeln!(out, "{}", cmd[1..].join(" ")).map_err(e)?,
        "env" => writeln!(out, "{}={}", arg(1)?, std::env::var(arg(1)?).unwrap_or_default()).map_err(e)?,
        // Filters for pipelines: stdin to stdout.
        "upper" | "rev" | "wc" => {
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input).map_err(e)?;
            match cmd[0] {
                "upper" => write!(out, "{}", input.to_uppercase()).map_err(e)?,
                "rev" => {
                    for line in input.lines() {
                        writeln!(out, "{}", line.chars().rev().collect::<String>()).map_err(e)?;
                    }
                }
                _ => writeln!(out, "{} {}", input.lines().count(), input.len()).map_err(e)?,
            }
        }
        "fail" => {
            out.flush().map_err(e)?;
            std::process::exit(arg(1)?.parse().map_err(|_| "fail: status")?);
        }
        // printf TEXT | tool upper | tool <last...>, with both children waited for.
        "pipe" => {
            let text = arg(1)?;
            let last: Vec<&str> = if cmd.len() > 2 { cmd[2..].to_vec() } else { vec!["rev"] };
            out.flush().map_err(e)?;
            let (r1, w1) = new_pipe()?;
            let mut w = unsafe { fs::File::from_raw_fd(w1 as i32) };
            w.write_all(text.as_bytes()).map_err(e)?;
            drop(w);
            let (r2, w2) = new_pipe()?;
            let a = spawn_child(&["tool", "upper"], &[[1, r1 as i32, 0], [1, w2 as i32, 1], [2, r1 as i32, 0], [2, w2 as i32, 0], [2, r2 as i32, 0]])?;
            unsafe {
                fd_close(r1);
                fd_close(w2);
            }
            let mut argv = vec!["tool"];
            argv.extend(&last);
            let b = spawn_child(&argv, &[[1, r2 as i32, 0], [2, r2 as i32, 0]])?;
            unsafe { fd_close(r2) };
            let (sa, sb) = (wait(a)?, wait(b)?);
            writeln!(out, "pipeline status {sa} {sb}").map_err(e)?;
            if wait(a).is_ok() {
                return Err("waited twice".into());
            }
        }
        "spawn" => {
            let args: Vec<String> = std::iter::once("tool").chain(cmd[2..].iter().copied()).map(|a| format!("{a:?}")).collect();
            let req = format!("{{\"package\":\"tool\",\"args\":[{}],\"stdin\":{:?}}}", args.join(","), arg(1)?);
            let mut buf = vec![0u8; 4096];
            let n = unsafe { spawn(req.as_ptr(), req.len() as u32, buf.as_mut_ptr(), buf.len() as u32) };
            writeln!(out, "spawned {}", answer(n, &buf)).map_err(e)?;
        }
        "log" => {
            let (topic, query) = (arg(1)?, arg(2)?);
            let mut buf = vec![0u8; 256];
            let n = unsafe { log_query(topic.as_ptr(), topic.len() as u32, query.as_ptr(), query.len() as u32, buf.as_mut_ptr(), buf.len() as u32) };
            writeln!(out, "log {}", answer(n, &buf)).map_err(e)?;
        }
        "sql" => {
            let (topic, sql) = (arg(1)?, arg(2)?);
            let req = format!("{{\"sql\":{sql:?},\"params\":[]}}");
            let mut buf = vec![0u8; 256];
            let n = unsafe { sql_query(topic.as_ptr(), topic.len() as u32, req.as_ptr(), req.len() as u32, buf.as_mut_ptr(), buf.len() as u32) };
            writeln!(out, "sql {}", answer(n, &buf)).map_err(e)?;
        }
        "user" => {
            let who = arg(1)?;
            let mut buf = vec![0u8; 256];
            let n = match who.parse::<i32>() {
                Ok(uid) => unsafe { user_lookup(std::ptr::null(), 0, uid, buf.as_mut_ptr(), buf.len() as u32) },
                Err(_) => unsafe { user_lookup(who.as_ptr(), who.len() as u32, 0, buf.as_mut_ptr(), buf.len() as u32) },
            };
            writeln!(out, "user {}", answer(n, &buf)).map_err(e)?;
        }
        "stage" => {
            let (topic, req) = (arg(1)?, arg(2)?);
            let rc = unsafe { topic_write(topic.as_ptr(), topic.len() as u32, req.as_ptr(), req.len() as u32) };
            writeln!(out, "stage {rc}").map_err(e)?;
        }
        other => return Err(format!("unknown command {other}")),
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut out = std::io::stdout().lock();
    for cmd in args.split(|a| *a == ";;") {
        if cmd.is_empty() {
            continue;
        }
        if let Err(err) = run(cmd, &mut out) {
            let _ = out.flush();
            eprintln!("tool: {err}");
            std::process::exit(1);
        }
    }
}
