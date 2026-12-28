//! Parts of the process kernel that are bookkeeping and text, as functions over plain data: no clock, no memory of a process, no descriptor table. The kernel that calls them
//! resolves descriptors, copies bytes, lets processes wait, and pays.
//!
//! - [`count`]: the counter behind an eventfd.
//! - [`signals`]: what a signalfd reads.
//! - [`ready`]: what a pipe or a stream says of itself, and the numbers that say whether that is new.
//! - [`epoll`]: the epolls of a job.
//! - [`proc`]: the names and texts of `/proc`.
//!
//! What a program sees of these comes out of here, made from the kernel's own state. A state has exactly one text, and a text that this would not have written is refused.
#![no_std]
extern crate alloc;
#[cfg(any(test, feature = "wasm", not(target_os = "zkvm")))]
extern crate std;

pub mod count;
pub mod epoll;
pub mod proc;
pub mod ready;
pub mod signals;
#[cfg(feature = "wasm")]
mod wasm;

/// Why not, by the numbers of WASI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Refused {
    /// Also of a place in `/proc` that is there, and not for this reader.
    Access = 2,
    /// Whoever may wait waits, the others are told `AGAIN`.
    Again = 6,
    BadDescriptor = 8,
    Exists = 20,
    Invalid = 28,
    Loop = 32,
    Missing = 44,
    Full = 51,
    NotDirectory = 54,
    NotPermitted = 63,
}

/// As `poll` and `epoll` name them.
pub mod events {
    pub const IN: u32 = 0x1;
    pub const PRI: u32 = 0x2;
    pub const OUT: u32 = 0x4;
    pub const ERR: u32 = 0x8;
    pub const HUP: u32 = 0x10;
    pub const RDNORM: u32 = 0x40;
    pub const RDBAND: u32 = 0x80;
    pub const WRNORM: u32 = 0x100;
    pub const WRBAND: u32 = 0x200;
    pub const RDHUP: u32 = 0x2000;
    /// How an entry of an epoll is to be reported: nothing that happens.
    pub const EXCLUSIVE: u32 = 1 << 28;
    pub const WAKEUP: u32 = 1 << 29;
    pub const ONESHOT: u32 = 1 << 30;
    pub const EDGE: u32 = 1 << 31;
}
