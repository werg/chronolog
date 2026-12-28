//! Handle-based FFI exposing `chronolog_wasi_proof_core::schedule::ProcessSchedule` to TypeScript.
//! Keeps `passes-wasm` strictly zero-import while running 100% of scheduling decisions in Rust.

use std::collections::BTreeMap;

use chronolog_wasi_proof_core::fit;
use chronolog_wasi_proof_core::schedule::{
    Blocked, End, FutexWord, OutsideWait, PickExt, PipeEnd, ProcessEnd, ProcessSchedule,
    ProcessSnapshot, ReapOutcome, Refused, ScheduleSnapshot, ThreadSnapshot, Wait, ANY_CHILD,
};

pub struct ScheduleStore {
    next_handle: u32,
    items: BTreeMap<u32, ProcessSchedule>,
}

impl ScheduleStore {
    pub fn new() -> Self {
        Self { next_handle: 1, items: BTreeMap::new() }
    }
    pub fn insert(&mut self, s: ProcessSchedule) -> u32 {
        let h = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        self.items.insert(h, s);
        h
    }
    pub fn get_mut(&mut self, h: u32) -> Option<&mut ProcessSchedule> {
        self.items.get_mut(&h)
    }
    pub fn remove(&mut self, h: u32) {
        self.items.remove(&h);
    }
}

// --- Tiny binary codec helpers ---

struct W<'a>(&'a mut Vec<u8>);
impl W<'_> {
    fn u8(&mut self, v: u8) { self.0.push(v); }
    fn u32(&mut self, v: u32) { self.0.extend_from_slice(&v.to_le_bytes()); }
    fn i32(&mut self, v: i32) { self.0.extend_from_slice(&v.to_le_bytes()); }
    fn u64(&mut self, v: u64) { self.0.extend_from_slice(&v.to_le_bytes()); }
    fn str(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.0.extend_from_slice(s.as_bytes());
    }
    fn u32s(&mut self, list: &[u32]) {
        self.u32(list.len() as u32);
        for &v in list { self.u32(v); }
    }
    fn pipe_end(&mut self, (pipe, end): PipeEnd) {
        self.u32(pipe);
        self.u8(if end == End::Read { 0 } else { 1 });
    }
    fn outside(&mut self, o: &OutsideWait) {
        let mut flags = 0u8;
        if o.stdin { flags |= 1; }
        if o.until.is_some() { flags |= 2; }
        if o.http.is_some() { flags |= 4; }
        if o.event { flags |= 8; }
        if o.fed { flags |= 16; }
        if o.news { flags |= 32; }
        self.u8(flags);
        if let Some(u) = o.until { self.u64(u); }
        if let Some(ref h) = o.http { self.str(h); }
    }
    fn opt_outside(&mut self, o: Option<&OutsideWait>) {
        match o {
            None => self.u8(0),
            Some(o) => { self.u8(1); self.outside(o); }
        }
    }
    fn wait(&mut self, w: &Wait) {
        match w {
            Wait::Pipe { ends, room, outside } => {
                self.u8(1);
                self.u32(ends.len() as u32);
                for &at in ends { self.pipe_end(at); }
                self.u32(*room as u32);
                self.opt_outside(outside.as_ref());
            }
            Wait::Child { pid, group, news } => {
                self.u8(2);
                self.i32(if *pid == ANY_CHILD { -1 } else { *pid as i32 });
                match group {
                    None => self.u8(0),
                    Some(g) => { self.u8(1); self.u32(*g); }
                }
                self.u32(*news);
            }
            Wait::Futex { at, outside } => {
                self.u8(3);
                match *at {
                    FutexWord::Local(addr) => { self.u8(0); self.u32(addr); }
                    FutexWord::Shared(id, _) => { self.u8(1); self.u32(id); }
                }
                self.opt_outside(outside.as_ref());
            }
        }
    }
    fn opt_wait(&mut self, w: Option<&Wait>) {
        match w {
            None => self.u8(0),
            Some(w) => self.wait(w),
        }
    }
    fn opt_end(&mut self, e: Option<ProcessEnd>) {
        match e {
            None => self.u8(0),
            Some(e) => {
                self.u8(1);
                self.i32(e.exit_code);
                match e.signal {
                    None => self.i32(-1),
                    Some(s) => self.i32(s),
                }
            }
        }
    }
}

struct R<'a>(&'a [u8]);
impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let head = self.0.get(..n).ok_or("eof")?;
        self.0 = &self.0[n..];
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, &'static str> { Ok(self.take(1)?[0]) }
    fn u32(&mut self) -> Result<u32, &'static str> { Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap())) }
    fn i32(&mut self) -> Result<i32, &'static str> { Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap())) }
    fn u64(&mut self) -> Result<u64, &'static str> { Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap())) }
    fn str(&mut self) -> Result<String, &'static str> {
        let n = self.u32()? as usize;
        let b = self.take(n)?;
        String::from_utf8(b.to_vec()).map_err(|_| "utf8")
    }
    fn pipe_end(&mut self) -> Result<PipeEnd, &'static str> {
        let pipe = self.u32()?;
        let end = match self.u8()? {
            0 => End::Read,
            1 => End::Write,
            _ => return Err("end"),
        };
        Ok((pipe, end))
    }
    fn opt_outside(&mut self) -> Result<Option<OutsideWait>, &'static str> {
        if self.u8()? == 0 { return Ok(None); }
        let flags = self.u8()?;
        let until = if flags & 2 != 0 { Some(self.u64()?) } else { None };
        let http = if flags & 4 != 0 { Some(self.str()?) } else { None };
        Ok(Some(OutsideWait {
            stdin: flags & 1 != 0,
            until,
            http,
            event: flags & 8 != 0,
            fed: flags & 16 != 0,
            news: flags & 32 != 0,
        }))
    }
    fn opt_wait(&mut self) -> Result<Option<Wait>, &'static str> {
        match self.u8()? {
            0 => Ok(None),
            1 => {
                let n = self.u32()? as usize;
                let mut ends = Vec::with_capacity(n);
                for _ in 0..n { ends.push(self.pipe_end()?); }
                let room = self.u32()? as usize;
                let outside = self.opt_outside()?;
                Ok(Some(Wait::Pipe { ends, room, outside }))
            }
            2 => {
                let pid_i = self.i32()?;
                let pid = if pid_i < 0 { ANY_CHILD } else { pid_i as u32 };
                let group = if self.u8()? == 0 { None } else { Some(self.u32()?) };
                let news = self.u32()?;
                Ok(Some(Wait::Child { pid, group, news }))
            }
            3 => {
                let at = match self.u8()? {
                    0 => FutexWord::Local(self.u32()?),
                    1 => FutexWord::Shared(self.u32()?, 0),
                    _ => return Err("futex"),
                };
                let outside = self.opt_outside()?;
                Ok(Some(Wait::Futex { at, outside }))
            }
            _ => Err("wait"),
        }
    }
    fn opt_end(&mut self) -> Result<Option<ProcessEnd>, &'static str> {
        if self.u8()? == 0 { return Ok(None); }
        let exit_code = self.i32()?;
        let sig = self.i32()?;
        Ok(Some(ProcessEnd { exit_code, signal: if sig < 0 { None } else { Some(sig) } }))
    }
}

fn err(out: &mut Vec<u8>, msg: &str) -> i32 {
    out.clear();
    out.extend_from_slice(msg.as_bytes());
    -1
}

/// Scalar queries (no input/output buffer needed).
pub fn query(store: &mut ScheduleStore, h: u32, op: u32, a: u32, b: u32, c: u32, out: &mut Vec<u8>) -> i64 {
    let Some(s) = store.get_mut(h) else {
        err(out, "PROCESS_SCHEDULE_INVALID_HANDLE");
        return i64::MIN;
    };
    match op {
        0 => s.next_pid() as i64,
        1 => s.memory() as i64,
        2 => s.size() as i64,
        3 => s.pipe_count() as i64,
        4 => s.running_pid().map_or(-1, |v| v as i64),
        5 => s.thread().map_or(-1, |v| v as i64),
        6 => i64::from(s.untold()),
        7 => i64::from(s.contended()),
        8 => i64::from(s.single()),
        9 => i64::from(s.has(a)),
        10 => i64::from(s.live(a)),
        11 => i64::from(s.waits(a)),
        12 => s.parent_of(a).unwrap_or(0) as i64,
        13 => s.children_of(a) as i64,
        14 => s.stopped_by(a) as i64,
        15 => i64::from(s.orphaned(a)),
        16 => i64::from(s.within(a, b)),
        17 => match s.try_may_start_in(a, b as i32) {
            Ok(v) => i64::from(v),
            Err(m) => { err(out, &m); i64::MIN }
        },
        18 => i64::from(s.interrupted(a)),
        19 => s.taken(a) as i64,
        20 => s.over().map_or(-1, |v| v as i64),
        // first_to_tell(pid=a, group=b (0=>None), news=c) -> -2 for None, -1 for ANY_CHILD, else pid
        21 => match s.first_to_tell(a, if b == 0 { None } else { Some(b) }, c) {
            None => -2,
            Some(ANY_CHILD) => -1,
            Some(pid) => pid as i64,
        },
        22 => match s.try_pipe(a) {
            Ok(p) => p as i64,
            Err(m) => { err(out, &m); i64::MIN }
        },
        23 => s.room_for(a, b, c != 0) as i64,
        24 => match s.try_start_thread(a) {
            Ok(Ok(tid)) => tid as i64,
            Ok(Err(Refused::Again)) => -1,
            Ok(Err(Refused::NoMemory)) => -2,
            Err(m) => { err(out, &m); i64::MIN }
        },
        25 => match s.stop(a, b as i32) {
            Ok(v) => i64::from(v),
            Err(m) => { err(out, &m); i64::MIN }
        },
        26 => match s.continue_proc(a) {
            Ok(None) => -1,
            Ok(Some(sig)) => sig as i64,
            Err(m) => { err(out, &m); i64::MIN }
        },
        27 => match s.try_setsid(a) {
            Ok(true) => 0,
            Ok(false) => 1, // EPERM
            Err(m) => { err(out, &m); i64::MIN }
        },
        28 => match s.try_setpgid(a, b, c) {
            Ok(Ok(())) => 0,
            Ok(Err(true)) => 1,  // ESRCH
            Ok(Err(false)) => 2, // EPERM
            Err(m) => { err(out, &m); i64::MIN }
        },
        // interrupt_thread(pid=a, tid=b)
        29 => i64::from(s.interrupt_thread(a, b)),
        // wake_at(pid=a, at_local_or_shared=b, is_shared=(c>>31), count=(c & 0x7fffffff))
        30 => {
            let at = if (c >> 31) != 0 { FutexWord::Shared(b, 0) } else { FutexWord::Local(b) };
            s.wake_at(a, at, c & 0x7fff_ffff) as i64
        }
        // read_check(pid=a, pipe=b, most=(c & 0x7fffffff), wait=((c>>31)!=0)) -> -1 if null/waited, else bytes
        31 => match s.read_check(a, b, (c & 0x7fff_ffff) as usize, (c >> 31) != 0) {
            Ok(None) => -1,
            Ok(Some(n)) => n as i64,
            Err(m) => { err(out, &m); i64::MIN }
        },
        _ => { err(out, "PROCESS_SCHEDULE_UNKNOWN_OP"); i64::MIN }
    }
}

/// Scalar mutating ops (returns >= 0 on success, -1 with error message in `out` on failure).
pub fn exec(store: &mut ScheduleStore, h: u32, op: u32, a: u32, b: u32, c: u32, d: u64, out: &mut Vec<u8>) -> i32 {
    let Some(s) = store.get_mut(h) else {
        return err(out, "PROCESS_SCHEDULE_INVALID_HANDLE");
    };
    let end_of = |v: u32| if v == 0 { End::Read } else { End::Write };
    match op {
        0 => { s.wake_tid(a); 0 }
        1 => match s.unblock(a) { Ok(()) => 0, Err(m) => err(out, &m) },
        2 => match s.try_pass(a) { Ok(()) => 0, Err(m) => err(out, &m) },
        3 => match s.cut(a, d) { Ok(()) => 0, Err(m) => err(out, &m) },
        4 => match s.try_end_thread(a) { Ok(()) => 0, Err(m) => err(out, &m) },
        5 => match s.try_alone(a) { Ok(()) => 0, Err(m) => err(out, &m) },
        6 => match s.try_holds(a, d) { Ok(None) => 0, Ok(Some(pid)) => pid as i32, Err(m) => err(out, &m) },
        7 => match s.ends_later(a, b as i32) { Ok(()) => 0, Err(m) => err(out, &m) },
        8 => match s.abandon(a) { Ok(()) => 0, Err(m) => err(out, &m) },
        9 => match s.try_starts_in(a, b as i32) { Ok(()) => 0, Err(m) => err(out, &m) },
        10 => match s.try_open(a, (b, end_of(c))) { Ok(()) => 0, Err(m) => err(out, &m) },
        11 => { s.close(a, (b, end_of(c))); 0 }
        12 => { s.keep((a, end_of(b))); 0 }
        13 => { s.leave((a, end_of(b))); 0 }
        14 => { s.shut((a, end_of(b))); 0 }
        15 => { s.feed(a, b as u8); 0 }
        16 => { s.put_len(a, fit(d)); 0 }
        17 => { s.empty(a); 0 }
        18 => { s.stir(a); 0 }
        19 => match s.try_wait_for_room(a, b, fit(d)) { Ok(()) => 0, Err(m) => err(out, &m) },
        20 => { s.read_commit(a, fit(d)); 0 }
        21 => { s.awake(a); 0 }
        // may_write_ext(pid=a, pipe=b, flags=c (bit0=wait, bit1=stays), bytes=d) -> -2 EPIPE, 0 waits, >0 allowed
        22 => match s.may_write_ext(a, b, d, (c & 1) != 0, (c & 2) != 0) {
            Ok(Ok(n)) => n as i32,
            Ok(Err(Blocked::Waits)) => 0,
            Ok(Err(Blocked::BrokenPipe)) => -2,
            Err(m) => err(out, &m),
        },
        23 => { s.replace_len(a, fit(d)); 0 }
        _ => err(out, "PROCESS_SCHEDULE_UNKNOWN_OP"),
    }
}

/// Buffer-based ops for structured inputs/outputs. Returns 0 on success (bytes in `out`), -1 on error (UTF-8 in `out`).
pub fn buf_op(store: &mut ScheduleStore, h: u32, op: u32, input: &[u8], out: &mut Vec<u8>) -> i32 {
    out.clear();
    let Some(s) = store.get_mut(h) else {
        return err(out, "PROCESS_SCHEDULE_INVALID_HANDLE");
    };
    let mut r = R(input);
    let mut w = W(out);
    match op {
        // 0: next(has_now: u8, now: u64, n_below: u32, below: u32[]) -> (kind: u8, ..., new_now: u64)
        0 => {
            let Ok(has_now) = r.u8() else { return err(out, "bad_input"); };
            let Ok(mut now) = r.u64() else { return err(out, "bad_input"); };
            let Ok(n_below) = r.u32() else { return err(out, "bad_input"); };
            let mut below = Vec::with_capacity(n_below as usize);
            for _ in 0..n_below {
                let Ok(v) = r.u32() else { return err(out, "bad_input"); };
                below.push(v);
            }
            let pick = s.next_ext(&below, if has_now != 0 { Some(&mut now) } else { None });
            match pick {
                PickExt::Run(pid, tid) => { w.u8(0); w.u32(pid); w.u32(tid); }
                PickExt::Done(end) => {
                    w.u8(1);
                    w.i32(end.exit_code);
                    w.i32(end.signal.unwrap_or(-1));
                }
                PickExt::Deadlock => { w.u8(2); }
                PickExt::Idle => { w.u8(3); }
            }
            w.u64(now);
            0
        }
        // 1: start(parent: u32, is_fork: u8, later: u8, n_ends: u32, ends[]) -> (tag: 0=pid, 1=EAGAIN, 2=ENOMEM)
        1 => {
            let (Ok(parent), Ok(is_fork), Ok(later)) = (r.u32(), r.u8(), r.u8()) else { return err(out, "bad_input"); };
            let ends_opt = if is_fork != 0 {
                None
            } else {
                let Ok(n) = r.u32() else { return err(out, "bad_input"); };
                let mut ends = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    let Ok(e) = r.pipe_end() else { return err(out, "bad_input"); };
                    ends.push(e);
                }
                Some(ends)
            };
            match s.start_ext(parent, ends_opt.as_deref(), later != 0) {
                Ok(Ok(pid)) => { w.u8(0); w.u32(pid); 0 }
                Ok(Err(Refused::Again)) => { w.u8(1); 0 }
                Ok(Err(Refused::NoMemory)) => { w.u8(2); 0 }
                Err(m) => err(out, &m),
            }
        }
        // 2: end(pid: u32, exit_code: i32, sig_or_neg1: i32) -> u32[] orphaned groups
        2 => {
            let (Ok(pid), Ok(exit_code), Ok(sig)) = (r.u32(), r.i32(), r.i32()) else { return err(out, "bad_input"); };
            let end = ProcessEnd { exit_code, signal: if sig < 0 { None } else { Some(sig) } };
            match s.end_ext(pid, end) {
                Ok(groups) => { w.u32s(&groups); 0 }
                Err(m) => err(out, &m),
            }
        }
        // 3: reap(pid: u32, child_i32: i32, wait: u8, has_group: u8, group: u32, news: u32)
        3 => {
            let (Ok(pid), Ok(child_i), Ok(wait), Ok(has_g), Ok(g), Ok(news)) =
                (r.u32(), r.i32(), r.u8(), r.u8(), r.u32(), r.u32()) else { return err(out, "bad_input"); };
            let child = if child_i < 0 { ANY_CHILD } else { child_i as u32 };
            let group = if has_g != 0 { Some(g) } else { None };
            match s.reap_ext(pid, child, wait != 0, group, news) {
                Ok(None) => { w.u8(0); 0 } // ECHILD
                Ok(Some(None)) => { w.u8(1); 0 } // null
                Ok(Some(Some(ReapOutcome::End(e)))) => {
                    w.u8(2); w.i32(e.exit_code); w.i32(e.signal.unwrap_or(-1)); 0
                }
                Ok(Some(Some(ReapOutcome::Stopped(sig)))) => { w.u8(3); w.i32(sig); 0 }
                Ok(Some(Some(ReapOutcome::Continued))) => { w.u8(4); 0 }
                Err(m) => err(out, &m),
            }
        }
        // 4: wait_for / sleep (pid: u32, has_due: u8, due: u64, n_ends: u32, ends[], opt_outside)
        4 => {
            let (Ok(pid), Ok(has_due), Ok(due), Ok(n)) = (r.u32(), r.u8(), r.u64(), r.u32()) else { return err(out, "bad_input"); };
            let mut ends = Vec::with_capacity(n as usize);
            for _ in 0..n {
                let Ok(e) = r.pipe_end() else { return err(out, "bad_input"); };
                ends.push(e);
            }
            let Ok(outside) = r.opt_outside() else { return err(out, "bad_input"); };
            match s.wait_for_ext(pid, ends, if has_due != 0 { Some(due) } else { None }, outside) {
                Ok(()) => 0,
                Err(m) => err(out, &m),
            }
        }
        // 5: wait_at(pid: u32, is_shared: u8, at: u32, has_due: u8, due: u64, opt_outside)
        5 => {
            let (Ok(pid), Ok(is_shared), Ok(at_v), Ok(has_due), Ok(due)) =
                (r.u32(), r.u8(), r.u32(), r.u8(), r.u64()) else { return err(out, "bad_input"); };
            let Ok(outside) = r.opt_outside() else { return err(out, "bad_input"); };
            let at = if is_shared != 0 { FutexWord::Shared(at_v, 0) } else { FutexWord::Local(at_v) };
            match s.wait_at_ext(pid, at, if has_due != 0 { Some(due) } else { None }, outside) {
                Ok(()) => 0,
                Err(m) => err(out, &m),
            }
        }
        // 6: ready_pids() -> u32[]
        6 => { w.u32s(&s.ready_pids()); 0 }
        // 7: threads_of(pid) -> u32[]
        7 => {
            let Ok(pid) = r.u32() else { return err(out, "bad_input"); };
            let tids: Vec<u32> = s.tids(pid).collect();
            w.u32s(&tids);
            0
        }
        // 8: living() -> u32[]
        8 => { w.u32s(&s.living()); 0 }
        // 9: members(group) -> u32[]
        9 => {
            let Ok(group) = r.u32() else { return err(out, "bad_input"); };
            w.u32s(&s.members(group));
            0
        }
        // 10: targets(pid, to: i32) -> (0=null | 1 + u32[])
        10 => {
            let (Ok(pid), Ok(to)) = (r.u32(), r.i32()) else { return err(out, "bad_input"); };
            match s.try_targets(pid, to) {
                Ok(None) => { w.u8(0); 0 }
                Ok(Some(list)) => { w.u8(1); w.u32s(&list); 0 }
                Err(m) => err(out, &m),
            }
        }
        // 11: place_of(pid) -> (0=none | 1 + group: u32 + session: u32)
        11 => {
            let Ok(pid) = r.u32() else { return err(out, "bad_input"); };
            match s.place_of(pid) {
                None => w.u8(0),
                Some((session, group)) => { w.u8(1); w.u32(group); w.u32(session); }
            }
            0
        }
        // 12: end_of(pid) -> opt_end
        12 => {
            let Ok(pid) = r.u32() else { return err(out, "bad_input"); };
            w.opt_end(s.end_of(pid));
            0
        }
        // 13: wait_of(tid) -> opt_wait
        13 => {
            let Ok(tid) = r.u32() else { return err(out, "bad_input"); };
            w.opt_wait(s.wait_of(tid));
            0
        }
        // 14: pipe state(pipe) -> (length: u32, room: u32, readers: u8, writers: u8)
        14 => {
            let Ok(pipe) = r.u32() else { return err(out, "bad_input"); };
            let (len, room, readers, writers) = s.state(pipe);
            w.u32(len as u32);
            w.u32(room as u32);
            w.u8(u8::from(readers));
            w.u8(u8::from(writers));
            0
        }
        // 15: timer(pid) -> (0=none | 1 + due: u64 + elapsed: u8)
        15 => {
            let Ok(pid) = r.u32() else { return err(out, "bad_input"); };
            match s.timer(pid) {
                None => w.u8(0),
                Some(t) => { w.u8(1); w.u64(t.due); w.u8(u8::from(t.elapsed)); }
            }
            0
        }
        // 16: outside() -> n: u32, (pid: u32, tid: u32, outside)*
        16 => {
            let list = s.outside();
            w.u32(list.len() as u32);
            for (pid, tid, o) in &list {
                w.u32(*pid);
                w.u32(*tid);
                w.outside(o);
            }
            0
        }
        // 17: waiting_candidates(pid) -> ordered list of waiting tids of pid (first thread first if waiting, then waiting order)
        17 => {
            let Ok(pid) = r.u32() else { return err(out, "bad_input"); };
            let ordered = s.waiting_tids_of(pid);
            w.u32s(&ordered);
            0
        }
        // 18: snapshot() -> binary ScheduleSnapshot
        18 => {
            match s.snapshot() {
                Ok(snap) => { write_snapshot(&mut w, &snap); 0 }
                Err(m) => err(out, &m),
            }
        }
        // 19: take_released() -> the pipes that lost the last holder of one end
        19 => { w.u32s(&s.take_released()); 0 }
        // 20: awaited() -> the pipes that somebody waits to read
        20 => { w.u32s(&s.awaited()); 0 }
        // 21: pids()
        21 => { w.u32s(&s.pids()); 0 }
        // 22: about(pid, tid)
        22 => {
            let (Ok(pid), Ok(tid)) = (r.u32(), r.u32()) else { return err(out, "bad_input"); };
            match s.about(pid, tid) {
                None => w.u8(0),
                Some((parent, group, session, threads, memory, end, state)) => {
                    w.u8(1);
                    w.u32(parent);
                    w.u32(group);
                    w.u32(session);
                    w.u32(threads);
                    w.u64(memory);
                    match end {
                        None => w.u8(0),
                        Some(e) => {
                            w.u8(1);
                            w.i32(e.exit_code);
                            w.i32(e.signal.map_or(-1, |s| s));
                        }
                    }
                    w.u8(state);
                }
            }
            0
        }
        // 23: fed_at(pipe)
        23 => {
            let Ok(pipe) = r.u32() else { return err(out, "bad_input"); };
            w.u8(s.fed_at(pipe));
            0
        }
        _ => err(out, "PROCESS_SCHEDULE_UNKNOWN_OP"),
    }
}

fn write_snapshot(w: &mut W<'_>, snap: &ScheduleSnapshot) {
    w.u32(snap.next_pid);
    w.u32(snap.next_pipe);
    match snap.cut {
        None => w.u8(0),
        Some((pid, used)) => { w.u8(1); w.u32(pid); w.u64(used); }
    }
    w.u32s(&snap.ready);
    match &snap.waiting {
        None => w.u8(0),
        Some(list) => { w.u8(1); w.u32s(list); }
    }
    w.u32(snap.processes.len() as u32);
    for p in &snap.processes {
        w.u32(p.pid);
        w.u32(p.parent);
        w.opt_wait(p.wait.as_ref());
        w.opt_end(p.end);
        w.u64(p.memory);
        match p.ended_at {
            None => w.u8(0),
            Some(v) => { w.u8(1); w.u64(v); }
        }
        w.u8(u8::from(p.interrupted) | (u8::from(p.left) << 1));
        w.u32(p.group);
        w.u32(p.session);
        w.i32(p.stopped);
        w.i32(p.ending);
        w.u32(p.news);
        w.u32(p.threads.len() as u32);
        for t in &p.threads {
            w.u32(t.tid);
            w.opt_wait(t.wait.as_ref());
            w.u8(u8::from(t.interrupted));
        }
        w.u32(p.ends.len() as u32);
        for &(at, count) in &p.ends {
            w.pipe_end(at);
            w.u32(count);
        }
    }
    w.u32(snap.pipes.len() as u32);
    for &(pipe, len) in &snap.pipes {
        w.u32(pipe);
        w.u32(len as u32);
    }
    w.u32(snap.kept.len() as u32);
    for &at in &snap.kept {
        w.pipe_end(at);
    }
}

pub fn restore(store: &mut ScheduleStore, limit_mem: u64, limit_procs: u32, input: &[u8], out: &mut Vec<u8>) -> i32 {
    out.clear();
    let parse = || -> Result<ScheduleSnapshot, &'static str> {
        let mut r = R(input);
        let next_pid = r.u32()?;
        let next_pipe = r.u32()?;
        let cut = if r.u8()? == 0 { None } else { Some((r.u32()?, r.u64()?)) };
        let n_ready = r.u32()? as usize;
        let mut ready = Vec::with_capacity(n_ready);
        for _ in 0..n_ready { ready.push(r.u32()?); }
        let waiting = if r.u8()? == 0 {
            None
        } else {
            let n = r.u32()? as usize;
            let mut list = Vec::with_capacity(n);
            for _ in 0..n { list.push(r.u32()?); }
            Some(list)
        };
        let n_procs = r.u32()? as usize;
        let mut processes = Vec::with_capacity(n_procs);
        for _ in 0..n_procs {
            let pid = r.u32()?;
            let parent = r.u32()?;
            let wait = r.opt_wait()?;
            let end = r.opt_end()?;
            let memory = r.u64()?;
            let ended_at = if r.u8()? == 0 { None } else { Some(r.u64()?) };
            let flags = r.u8()?;
            let interrupted = flags & 1 != 0;
            let left = flags & 2 != 0;
            let group = r.u32()?;
            let session = r.u32()?;
            let stopped = r.i32()?;
            let ending = r.i32()?;
            let news = r.u32()?;
            let n_threads = r.u32()? as usize;
            let mut threads = Vec::with_capacity(n_threads);
            for _ in 0..n_threads {
                threads.push(ThreadSnapshot { tid: r.u32()?, wait: r.opt_wait()?, interrupted: r.u8()? != 0 });
            }
            let n_ends = r.u32()? as usize;
            let mut ends = Vec::with_capacity(n_ends);
            for _ in 0..n_ends { ends.push((r.pipe_end()?, r.u32()?)); }
            processes.push(ProcessSnapshot {
                pid, parent, wait, end, memory, ended_at, interrupted, group, session, stopped, ending, news, left, threads, ends,
            });
        }
        let n_pipes = r.u32()? as usize;
        let mut pipes = Vec::with_capacity(n_pipes);
        for _ in 0..n_pipes { pipes.push((r.u32()?, r.u32()? as usize)); }
        let n_kept = r.u32()? as usize;
        let mut kept = Vec::with_capacity(n_kept);
        for _ in 0..n_kept { kept.push(r.pipe_end()?); }
        Ok(ScheduleSnapshot { next_pid, next_pipe, cut, ready, waiting, processes, pipes, kept })
    };
    let snap = match parse() {
        Ok(s) => s,
        Err(_) => return err(out, "PROCESS_SCHEDULE_STATE_INVALID"),
    };
    match ProcessSchedule::restore(snap, limit_mem, limit_procs as usize) {
        Ok(s) => store.insert(s) as i32,
        Err(msg) => err(out, msg),
    }
}
