//! What a signalfd reads: the signals pending for the process that reads, those of its set, in records of 128 bytes. The descriptor holds nothing but the set.
use crate::{events, Refused};
use alloc::vec::Vec;

pub const RECORD: usize = 128;
const KILL: u32 = 9;
const STOP: u32 = 19;
/// ILL, TRAP, BUS, FPE, SEGV, SYS: Linux takes them before all others.
const FIRST: u64 = bit(4) | bit(5) | bit(7) | bit(8) | bit(11) | bit(31);

const fn bit(signal: u32) -> u64 {
    1 << (signal - 1)
}

/// A signal that is pending. What the kernel does not know of it is 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pending {
    /// 1 to 64.
    pub signal: u32,
    /// `si_code`: 0 for `kill`, 1 to 6 of a child, 128 for the kernel's own.
    pub code: i32,
    /// Who sent it, or which child, as the reader numbers processes; 0 for one that it does not see.
    pub pid: u32,
    pub uid: u32,
    /// Of a child: how it ended, and its time in hundredths of a second.
    pub status: i32,
    pub user: u64,
    pub system: u64,
}

/// The set as it is kept: `KILL` and `STOP` are in none.
pub fn set(low: u32, high: u32) -> u64 {
    (u64::from(high) << 32 | u64::from(low)) & !(bit(KILL) | bit(STOP))
}
fn is_in(set: u64, signal: u32) -> bool {
    (1..=64).contains(&signal) && set & bit(signal) != 0
}
/// Costs the pending signals, as `read` does; at most 64, since each is pending once.
pub fn ready(set: u64, pending: &[Pending]) -> u32 {
    if pending.iter().any(|p| is_in(set, p.signal)) { events::IN } else { 0 }
}

/// Which of the pending signals a read into `room` bytes takes, by their places in the list, in the order of its records. The kernel takes these off.
pub fn read(set: u64, pending: &[Pending], room: usize) -> Result<Vec<usize>, Refused> {
    if room < RECORD {
        return Err(Refused::Invalid);
    }
    let order = |first: bool| (1..=64).filter(move |signal| set & bit(*signal) != 0 && (FIRST & bit(*signal) != 0) == first);
    let taken: Vec<usize> = order(true).chain(order(false)).filter_map(|signal| pending.iter().position(|p| p.signal == signal)).take(room / RECORD).collect();
    if taken.is_empty() { Err(Refused::Again) } else { Ok(taken) }
}

/// `struct signalfd_siginfo`.
pub fn record(p: &Pending) -> [u8; RECORD] {
    let mut out = [0; RECORD];
    let mut put = |at: usize, bytes: &[u8]| out[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, &p.signal.to_le_bytes());
    put(8, &p.code.to_le_bytes());
    put(12, &p.pid.to_le_bytes());
    put(16, &p.uid.to_le_bytes());
    put(40, &p.status.to_le_bytes());
    put(56, &p.user.to_le_bytes());
    put(64, &p.system.to_le_bytes());
    out
}
