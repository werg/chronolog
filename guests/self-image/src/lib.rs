//! A program that has loaded something writes **itself** out: the same module, whose data are its memory as it is now.
//! An instance of that starts where the loading ended. It is an ordinary module with a hash of its own, and what
//! made it is an ordinary run of an ordinary program (docs/WASM_IMAGES.md).
//!
//! What a module holds beside its memory does not get into the image. So it is refused if it has another global
//! that changes than the stack pointer, a start function, several tables or memories, or segments its code can
//! use. An instruction that changes the table can't be seen here: `assertImageable` in `@chronolog/materializer` looks.
//!
//! Nothing here allocates: what it writes is the memory it stands in.
#![no_std]
#![cfg(target_arch = "wasm32")]

use core::ptr::{addr_of, addr_of_mut, read_unaligned, read_volatile, write_volatile};

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn path_open(dir: i32, look: i32, path: *const u8, len: usize, open: i32, rights: i64, inherit: i64, flags: i32, fd: *mut i32) -> i32;
    fn fd_read(fd: i32, list: *const Span, n: usize, got: *mut usize) -> i32;
    fn fd_write(fd: i32, list: *const Span, n: usize, wrote: *mut usize) -> i32;
    fn fd_close(fd: i32) -> i32;
}
unsafe extern "C" {
    // The linker's: where the stack lies.
    static __stack_low: u8;
    static __stack_high: u8;
}

#[repr(C)]
struct Span { at: *const u8, len: usize }

const ROOM: usize = 1 << 16;
/// What is read and not used yet, and after it what is to be written. It isn't part of the image.
static mut WORK: [u8; 2 * ROOM] = [0; 2 * ROOM];
/// Set in the image, so that it can't be asked for an image again.
static mut MADE: bool = false;

/// Is this an instance of an image?
pub fn is_image() -> bool { unsafe { read_volatile(addr_of!(MADE)) } }

type Outcome<T = ()> = Result<T, &'static str>;

struct Input { fd: i32, at: usize, end: usize }
impl Input {
    fn byte(&mut self) -> Outcome<Option<u8>> {
        if self.at == self.end {
            let span = Span { at: addr_of!(WORK).cast(), len: ROOM };
            let mut got = 0;
            if unsafe { fd_read(self.fd, &span, 1, &mut got) } != 0 { return Err("the module can't be read"); }
            (self.at, self.end) = (0, got);
            if got == 0 { return Ok(None); }
        }
        self.at += 1;
        Ok(Some(unsafe { *addr_of!(WORK).cast::<u8>().add(self.at - 1) }))
    }
    fn need(&mut self) -> Outcome<u8> { self.byte()?.ok_or("the module is cut short") }
    /// An unsigned number, and how many bytes it took.
    fn number(&mut self) -> Outcome<(u32, u32)> {
        let (mut n, mut k) = (0u64, 0);
        loop {
            let b = self.need()?;
            n |= u64::from(b & 127) << (7 * k);
            k += 1;
            if b & 128 == 0 { return u32::try_from(n).map(|n| (n, k)).map_err(|_| "a number is too large"); }
            if k == 5 { return Err("a number is too long"); }
        }
    }
}

struct Output { fd: i32, len: usize }
impl Output {
    fn send(&self, mut at: *const u8, mut len: usize) -> Outcome {
        while len > 0 {
            let span = Span { at, len };
            let mut wrote = 0;
            if unsafe { fd_write(self.fd, &span, 1, &mut wrote) } != 0 || wrote == 0 || wrote > len { return Err("the image can't be written"); }
            at = at.wrapping_add(wrote);
            len -= wrote;
        }
        Ok(())
    }
    fn flush(&mut self) -> Outcome {
        self.send(addr_of!(WORK).cast::<u8>().wrapping_add(ROOM), self.len)?;
        self.len = 0;
        Ok(())
    }
    fn byte(&mut self, b: u8) -> Outcome {
        if self.len == ROOM { self.flush()?; }
        unsafe { *addr_of_mut!(WORK).cast::<u8>().add(ROOM + self.len) = b };
        self.len += 1;
        Ok(())
    }
    fn unsigned(&mut self, mut n: u32) -> Outcome {
        loop {
            let b = (n & 127) as u8;
            n >>= 7;
            if n == 0 { return self.byte(b); }
            self.byte(b | 128)?;
        }
    }
    /// `i32.const` takes a signed number.
    fn signed(&mut self, mut n: i32) -> Outcome {
        loop {
            let b = (n & 127) as u8;
            n >>= 7;
            if (n == 0 && b & 64 == 0) || (n == -1 && b & 64 != 0) { return self.byte(b); }
            self.byte(b | 128)?;
        }
    }
    /// A stretch of this memory.
    fn memory(&mut self, from: usize, to: usize) -> Outcome {
        if to - from >= 4096 {
            self.flush()?;
            return self.send(core::ptr::without_provenance(from), to - from);
        }
        for at in from..to { self.byte(unsafe { read_volatile(core::ptr::without_provenance::<u8>(at)) })?; }
        Ok(())
    }
}

const fn unsigned_size(n: u32) -> u32 { if n == 0 { 1 } else { (38 - n.leading_zeros()) / 7 } }
const fn signed_size(n: i32) -> u32 { let m = if n < 0 { !n } else { n } as u32; (39 - m.leading_zeros()) / 7 }

/// The stretches of this memory that hold anything. One ends where `gap` zeros follow, or where something begins
/// that is not part of the image: the stack, since an instance starts with an empty one, and what is used here.
struct Pieces { at: usize, end: usize, gap: usize, without: [(usize, usize); 2] }
impl Pieces {
    fn new(gap: usize) -> Pieces {
        let work = addr_of!(WORK) as usize;
        let stack = (addr_of!(__stack_low) as usize, addr_of!(__stack_high) as usize);
        let mut without = [stack, (work, work + 2 * ROOM)];
        if without[0].0 > without[1].0 { without.swap(0, 1); }
        // (address 0 may hold something, but no pointer of Rust's leads there; the stack or a guard lies there)
        Pieces { at: 8, end: core::arch::wasm32::memory_size(0) << 16, gap, without }
    }
    fn next(&mut self) -> Option<(usize, usize)> {
        loop {
            for (from, to) in self.without { if self.at >= from && self.at < to { self.at = to; } }
            let stop = self.without.iter().map(|w| w.0).filter(|&w| w >= self.at).min().unwrap_or(self.end).min(self.end);
            let from = skip_zeros(self.at, stop);
            if from == stop {
                if stop == self.end { self.at = stop; return None; }
                self.at = stop;
                continue;
            }
            let mut to = from;
            loop {
                while to < stop && byte(to) != 0 { to += 1; }
                let more = skip_zeros(to, stop.min(to + self.gap));
                if more == stop || more == to + self.gap { break; }
                to = more;
            }
            self.at = to;
            return Some((from, to));
        }
    }
}
fn byte(at: usize) -> u8 { unsafe { read_volatile(core::ptr::without_provenance(at)) } }
fn skip_zeros(mut at: usize, stop: usize) -> usize {
    while at < stop {
        if stop - at >= 64 && unsafe { (0..8).fold(0, |all, k| all | read_unaligned(core::ptr::without_provenance::<u64>(at + 8 * k))) } == 0 { at += 64; continue; }
        if byte(at) != 0 { return at; }
        at += 1;
    }
    stop
}

/// Engines take at most 100,000 segments.
const MOST: u32 = 50_000;

fn data(out: &mut Output) -> Outcome {
    let mut gap = 16;
    let (count, size) = loop {
        let (mut count, mut size, mut all) = (0u32, 0u32, Pieces::new(gap));
        while let Some((from, to)) = all.next() {
            count += 1;
            size += 3 + signed_size(from as i32) + unsigned_size((to - from) as u32) + (to - from) as u32;
        }
        if count <= MOST { break (count, size); }
        gap *= 2;
    };
    out.byte(11)?;
    out.unsigned(unsigned_size(count) + size)?;
    out.unsigned(count)?;
    let mut all = Pieces::new(gap);
    while let Some((from, to)) = all.next() {
        out.byte(0)?;
        out.byte(0x41)?;
        out.signed(from as i32)?;
        out.byte(0x0b)?;
        out.unsigned((to - from) as u32)?;
        out.memory(from, to)?;
    }
    Ok(())
}

/// Copies a global section of `size` bytes and sees that only the stack pointer can change.
fn globals(module: &mut Input, out: &mut Output, size: u32) -> Outcome {
    let mut left = size;
    let mut take = |module: &mut Input, out: &mut Output| -> Outcome<u8> {
        left = left.checked_sub(1).ok_or("the globals are cut short")?;
        let b = module.need()?;
        out.byte(b)?;
        Ok(b)
    };
    let number = |module: &mut Input, out: &mut Output, take: &mut dyn FnMut(&mut Input, &mut Output) -> Outcome<u8>| -> Outcome<i64> {
        let (mut n, mut k) = (0i64, 0);
        loop {
            let b = take(module, out)?;
            if k < 63 { n |= i64::from(b & 127) << k; }
            k += 7;
            if b & 128 == 0 { return Ok(if k < 64 && b & 64 != 0 { n | (-1 << k) } else { n }); }
        }
    };
    let mut count = 0u32;
    let mut k = 0;
    loop { let b = take(module, out)?; count |= u32::from(b & 127) << k; k += 7; if b & 128 == 0 { break; } if k > 28 { return Err("a number is too long"); } }
    for _ in 0..count {
        let kind = take(module, out)?;
        let changes = take(module, out)? != 0;
        let (op, mut value) = (take(module, out)?, 0);
        match op {
            0x41 | 0x42 | 0x23 | 0xd0 | 0xd2 => value = number(module, out, &mut take)?,
            0x43 => for _ in 0..4 { take(module, out)?; },
            0x44 => for _ in 0..8 { take(module, out)?; },
            _ => return Err("a global begins in a way that isn't known here"),
        }
        if take(module, out)? != 0x0b { return Err("a global begins in a way that isn't known here"); }
        if changes && !(kind == 0x7f && op == 0x41 && value as i32 as usize == addr_of!(__stack_high) as usize) {
            return Err("a global other than the stack pointer can change");
        }
    }
    if left != 0 { return Err("the globals are too long"); }
    Ok(())
}

fn copy(module: &mut Input, out: &mut Output) -> Outcome {
    for want in *b"\0asm\x01\0\0\0" {
        if module.need()? != want { return Err("this isn't a module"); }
        out.byte(want)?;
    }
    let (mut had_memory, mut had_data) = (false, false);
    while let Some(id) = module.byte()? {
        let (mut size, _) = module.number()?;
        match id {
            5 => {
                let (count, a) = module.number()?;
                let (flags, b) = module.number()?;
                let (_, c) = module.number()?;
                if count != 1 || flags > 1 { return Err("one plain memory is expected"); }
                let pages = core::arch::wasm32::memory_size(0) as u32;
                size = size.checked_sub(a + b + c).ok_or("the memory is cut short")?;
                out.byte(5)?;
                out.unsigned(2 + unsigned_size(pages) + size)?;
                out.byte(1)?;
                out.byte(flags as u8)?;
                out.unsigned(pages)?;
                had_memory = true;
            }
            11 if had_data => return Err("the module has its data twice"),
            11 => {
                for _ in 0..size { module.need()?; }
                data(out)?;
                (had_data, size) = (true, 0);
            }
            8 => return Err("the module has a start function"),
            12 => return Err("the module counts its segments, so its code may use them"),
            _ => {
                out.byte(id)?;
                out.unsigned(size)?;
                if id == 6 { globals(module, out, size)?; size = 0; }
                if id == 4 && size > 0 {
                    let (count, n) = module.number()?;
                    if count != 1 { return Err("one table is expected"); }
                    out.byte(1)?;
                    if n != 1 { return Err("the tables are written in an unusual way"); }
                    size -= 1;
                }
            }
        }
        for _ in 0..size { let b = module.need()?; out.byte(b)?; }
    }
    if !had_memory || !had_data { return Err("the module has no memory or no data"); }
    out.flush()
}

/// Writes the module at `module`, which has to be the one that is running, to `image` with this memory as its data.
/// Paths are relative to `/`, the first folder a WASI program is given. Returns the image's error, or nothing.
///
/// Call it from the outermost entry: what lies on the stack is not in the image.
pub fn write(module: &str, image: &str) -> Outcome {
    if is_image() { return Err("an image writes no image"); }
    let open = |path: &str, create: i32, rights: i64| {
        let mut fd = -1;
        if unsafe { path_open(3, 0, path.as_ptr(), path.len(), create, rights, 0, 0, &mut fd) } == 0 { Ok(fd) } else { Err("a file can't be opened") }
    };
    let input = open(module, 0, 2)?;
    let output = open(image, 9, 64)?;
    unsafe { write_volatile(addr_of_mut!(MADE), true) };
    let done = copy(&mut Input { fd: input, at: 0, end: 0 }, &mut Output { fd: output, len: 0 });
    unsafe { write_volatile(addr_of_mut!(MADE), false) };
    unsafe { fd_close(input); if fd_close(output) != 0 { return done.and(Err("the image can't be written")); } }
    done
}
