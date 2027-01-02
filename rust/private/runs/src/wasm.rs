//! What `runs.wasm` offers. It imports nothing. The host asks for room with `runs_alloc`, writes canonical JSON there, calls `runs_call`, and reads the answer, JSON too,
//! at `runs_out_ptr`. The answer stays until the next call. After −1 there is none: the input isn't in the form.
//!
//! RUNS is one of the texts of `form.rs`, in a request's form or a task's.
//!
//! | op | in | out |
//! |---|---|---|
//! | 1 `read_request` | RUNS in a request's form | `null` |
//! | 2 `read_task` | RUNS in a task's form | `null` |
//! | 3 `readers` | RUNS | `null` for nobody, `{"k":…,"who":[ID, …]}`, or `{"k":…,"n":…,"of":"short", "steady" or {"epoch":ID},"redos":…}` |
//! | 4 `under` | `[RUNS,RUNS]` | whether the first lets nobody read whom the second doesn't |
//! | 5 `may_follow` | `[RUNS,RUNS]`: as it was asked, and as it would go on | `true` or `false` |
//! | 6 `seal_for` | `{"asked":RUNS,"draft":ID,"floor":[RUNS, …]}` | `draft`, or `null` where the floor doesn't allow it |
//! | 7 `shape` | `{"colluders":…,"dropouts":…}` | `{"c":…,"cap":…,"d":…,"k":…,"n":…,"providers":… or null}`, or `null` |
//! | 8 `meets` | `{"min":{"c":…,"keyed":…,"named":…,"providers":…,"risk5":"…","split":…,"strict":…,"trusted":…},"runs":RUNS,"seen":{"providers":…,"risk5":"…"}}` | `true` or `false` |
//! | 9 `counts` | `{"mode":"trusted", "split", "keyed" or "strict","runs":RUNS}` | `true` or `false` |
//! | 10 `offered` | `{"offers":[[colluders,dropouts,redos], …at most 4],"wanted":{"colluders":…,"dropouts":…}}` | the place of the one to take, from 0, or `null` |

use crate::form::{read, Cursor, Place};
use crate::readers::{may_follow, meets, readers, seal_for, under, Minimum, Readers, Seen, Source};
use crate::shape::{offered, provider_cap, providers, shape, Offer, Withstand, MOST_OFFERS};
use crate::{counts, Id, Mode, Runs};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Most floors that one call compares with.
const MOST_FLOORS: usize = 64;

fn hex(id: &Id) -> String { format!("\"{:032x}{:032x}\"", id.high, id.low) }

impl Cursor<'_> {
    /// In either form.
    fn any(&mut self) -> Option<Runs> {
        let mut task = self.again();
        if let Some(read) = self.runs(Place::Request) { return Some(read.runs) }
        let read = task.runs(Place::Task)?;
        *self = task;
        Some(read.runs)
    }
    /// A number of up to 2^128, which JSON has no exact one for: its digits as a text.
    fn long(&mut self) -> Option<u128> {
        self.word("\"")?;
        let n = self.number(u128::MAX)?;
        self.word("\"")?;
        Some(n)
    }
    fn two(&mut self) -> Option<(Runs, Runs)> {
        self.word("[")?;
        let a = self.any()?;
        self.word(",")?;
        let b = self.any()?;
        self.word("]")?;
        Some((a, b))
    }
    fn minimum(&mut self) -> Option<Minimum> {
        self.word("{\"c\":")?;
        let c = self.small(u32::MAX)?;
        self.word(",\"keyed\":")?;
        let keyed = self.yes_or_no()?;
        self.word(",\"named\":")?;
        let named = self.yes_or_no()?;
        self.word(",\"providers\":")?;
        let providers = self.small(u32::MAX)?;
        self.word(",\"risk5\":")?;
        let risk5 = self.long()?;
        self.word(",\"split\":")?;
        let split = self.yes_or_no()?;
        self.word(",\"strict\":")?;
        let strict = self.yes_or_no()?;
        self.word(",\"trusted\":")?;
        let trusted = self.yes_or_no()?;
        self.word("}")?;
        Some(Minimum { trusted, split, keyed, strict, c, risk5, named, providers })
    }
    fn seen(&mut self) -> Option<Seen> {
        self.word("{\"providers\":")?;
        let providers = self.small(u32::MAX)?;
        self.word(",\"risk5\":")?;
        let risk5 = self.long()?;
        self.word("}")?;
        Some(Seen { risk5, providers })
    }
    fn withstand(&mut self) -> Option<Withstand> {
        self.word("{\"colluders\":")?;
        let colluders = self.small(u32::MAX)?;
        self.word(",\"dropouts\":")?;
        let dropouts = self.small(u32::MAX)?;
        self.word("}")?;
        Some(Withstand { colluders, dropouts })
    }
    fn offer(&mut self) -> Option<Offer> {
        self.word("[")?;
        let colluders = self.small(u32::MAX)?;
        self.word(",")?;
        let dropouts = self.small(u32::MAX)?;
        self.word(",")?;
        let redos = self.small(u32::MAX)?;
        self.word("]")?;
        Some(Offer { colluders, dropouts, redos })
    }
    fn mode(&mut self) -> Option<Mode> {
        if self.takes("\"trusted\"") { return Some(Mode::Trusted) }
        if self.takes("\"split\"") { return Some(Mode::Split) }
        if self.takes("\"keyed\"") { return Some(Mode::Keyed) }
        self.word("\"strict\"")?;
        Some(Mode::Strict)
    }
}

fn said(r: &Readers) -> String {
    match r {
        Readers::Nobody => "null".to_string(),
        Readers::Named { who, k } => {
            let ids: Vec<String> = who.ids.iter().take(who.len).map(hex).collect();
            format!("{{\"k\":{k},\"who\":[{}]}}", ids.join(","))
        }
        Readers::Seats { of, n, k, redos } => {
            let of = match of {
                Source::Short => "\"short\"".to_string(),
                Source::Steady => "\"steady\"".to_string(),
                Source::Epoch(id) => format!("{{\"epoch\":{}}}", hex(id)),
            };
            format!("{{\"k\":{k},\"n\":{n},\"of\":{of},\"redos\":{redos}}}")
        }
    }
}

/// The answer to one call, or None.
pub fn call(op: u32, text: &[u8]) -> Option<String> {
    let mut at = Cursor::new(text);
    let out = match op {
        1 => return read(text, Place::Request).map(|_| "null".to_string()),
        2 => return read(text, Place::Task).map(|_| "null".to_string()),
        3 => said(&readers(&at.any()?)),
        4 => {
            let (a, b) = at.two()?;
            under(&a, &b).to_string()
        }
        5 => {
            let (from, to) = at.two()?;
            may_follow(&from, &to).to_string()
        }
        6 => {
            at.word("{\"asked\":")?;
            let asked = at.any()?;
            at.word(",\"draft\":")?;
            let draft = at.id()?;
            at.word(",\"floor\":")?;
            let floor = at.list(MOST_FLOORS, Cursor::any)?;
            at.word("}")?;
            seal_for(&floor, &asked, draft).map_or("null".to_string(), |s| hex(&s.request()))
        }
        7 => {
            let wanted = at.withstand()?;
            match shape(wanted) {
                None => "null".to_string(),
                Some(s) => {
                    let least = providers(s).map_or("null".to_string(), |p| p.to_string());
                    format!("{{\"c\":{},\"cap\":{},\"d\":{},\"k\":{},\"n\":{},\"providers\":{least}}}", s.c, provider_cap(s.k), s.d, s.k, s.n)
                }
            }
        }
        8 => {
            at.word("{\"min\":")?;
            let min = at.minimum()?;
            at.word(",\"runs\":")?;
            let runs = at.any()?;
            at.word(",\"seen\":")?;
            let seen = at.seen()?;
            at.word("}")?;
            meets(&min, &runs, &seen).to_string()
        }
        9 => {
            at.word("{\"mode\":")?;
            let mode = at.mode()?;
            at.word(",\"runs\":")?;
            let runs = at.any()?;
            at.word("}")?;
            counts(&runs, mode).to_string()
        }
        10 => {
            at.word("{\"offers\":")?;
            let offers = at.list(MOST_OFFERS, Cursor::offer)?;
            at.word(",\"wanted\":")?;
            let wanted = at.withstand()?;
            at.word("}")?;
            offered(&offers, &wanted).map_or("null".to_string(), |i| i.to_string())
        }
        _ => return None,
    };
    at.end()?;
    Some(out)
}

/// The boundary itself. Pointers are 32 bits, so it exists on wasm32 alone.
#[cfg(target_arch = "wasm32")]
mod exports {
    use std::sync::{Mutex, MutexGuard};

    static OUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

    fn out() -> MutexGuard<'static, Vec<u8>> {
        // A panic ends the module, so nobody finds the lock poisoned
        OUT.lock().unwrap_or_else(|e| e.into_inner())
    }
    #[no_mangle]
    pub extern "C" fn runs_alloc(len: u32) -> u32 {
        Box::into_raw(vec![0u8; len as usize].into_boxed_slice()) as *mut u8 as u32
    }
    /// Gives back what `runs_alloc` gave for the same `len`. To be called once for each.
    #[no_mangle]
    pub extern "C" fn runs_free(ptr: u32, len: u32) {
        // Safe as long as the host keeps to the line above: this is the box that `runs_alloc` let go of
        drop(unsafe { Box::from_raw(core::ptr::slice_from_raw_parts_mut(ptr as *mut u8, len as usize)) });
    }
    #[no_mangle]
    pub extern "C" fn runs_call(op: u32, ptr: u32, len: u32) -> i32 {
        // Safe as long as the host gives what `runs_alloc` gave: nothing else writes there during the call, as the module has one thread
        let text = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
        let answer = super::call(op, text);
        let code = if answer.is_some() { 0 } else { -1 };
        *out() = answer.unwrap_or_default().into_bytes();
        code
    }
    #[no_mangle]
    pub extern "C" fn runs_out_ptr() -> u32 {
        out().as_ptr() as u32
    }
    #[no_mangle]
    pub extern "C" fn runs_out_len() -> u32 {
        out().len() as u32
    }
}
