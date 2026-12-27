//! The counter behind an eventfd: a number from 0 to 2^64-2. Each call costs the same.
use crate::{events, Refused};

pub const NONBLOCK: u32 = 4;
pub const SEMAPHORE: u32 = 1;
pub const MOST: u64 = u64::MAX - 1;

/// Whether `event_open` knows all these flags.
pub fn flags(flags: u32) -> Result<(), Refused> {
    if flags & !(NONBLOCK | SEMAPHORE) == 0 { Ok(()) } else { Err(Refused::Invalid) }
}

/// What a read into `room` bytes gives (8 bytes, little-endian), and what is left.
pub fn read(count: u64, semaphore: bool, room: usize) -> Result<(u64, u64), Refused> {
    match (room, count) {
        (..8, _) => Err(Refused::Invalid),
        (_, 0) => Err(Refused::Again),
        _ if semaphore => Ok((1, count - 1)),
        _ => Ok((count, 0)),
    }
}

/// The count after a write of these bytes. Exactly 8, as Linux wants them.
pub fn write(count: u64, bytes: &[u8]) -> Result<u64, Refused> {
    let more = u64::from_le_bytes(bytes.try_into().map_err(|_| Refused::Invalid)?);
    if more == u64::MAX {
        return Err(Refused::Invalid);
    }
    count.checked_add(more).filter(|sum| *sum <= MOST).ok_or(Refused::Again)
}

pub fn ready(count: u64) -> u32 {
    (if count > 0 { events::IN } else { 0 }) | (if count < MOST { events::OUT } else { 0 })
}

/// The count as the bytes of a pipe: none for 0, so that a pipe with something in it is one that can be read.
pub fn bytes(count: u64) -> Option<[u8; 8]> {
    (count > 0).then(|| count.to_le_bytes())
}
/// The count of a pipe that holds these bytes. A checkpoint may come from anywhere: what no counter leaves is refused.
pub fn from_bytes(bytes: &[u8]) -> Result<u64, Refused> {
    if bytes.is_empty() {
        return Ok(0);
    }
    let count = u64::from_le_bytes(bytes.try_into().map_err(|_| Refused::Invalid)?);
    if (1..=MOST).contains(&count) { Ok(count) } else { Err(Refused::Invalid) }
}
