//! What every program of the spike shares: hashing, the state tree read by nodes, and the words to the host.
//! One thread, one call at a time, no allocator: all memory is laid out here, so `static mut` is a plain global.
#![no_std]
#![allow(static_mut_refs, clippy::missing_safety_doc)]

pub mod bytes;
pub mod hash;
pub mod kernel;
pub mod nodes;

/// The words a kernel's module asks its host. The names are ones that Chronolog's meter lets through today (`ALLOWED_PROC_IMPORTS`), so that the
/// same bytes can be metered without a change there; what they mean here is only what this says.
pub mod host {
    #[link(wasm_import_module = "chronolog_proc")]
    extern "C" {
        /// The node with this digest: its tag (4 bytes) and content are put at `out`. How many bytes, or 0 if this device hasn't got it.
        #[link_name = "cas_get"]
        pub fn node(digest: *const u32, out: *mut u8) -> i32;
        /// One BLAKE3 compression: `cv` (32 bytes) over `block` (64), length and flags in `how`, into `out` (32).
        #[link_name = "sha256"]
        pub fn compress(cv: *const u32, block: *const u32, out: *mut u32, how: u32) -> i32;
        /// Run the program below on these bytes. Its answer is put at `out`; how many bytes.
        #[link_name = "topic_write"]
        pub fn call(at: *const u8, len: u32, out: *mut u8) -> i32;
    }
}

/// Hash with the host's word instead of here.
pub const HOST_HASH: u32 = 1;
/// Ask the host for a node that is not here. Otherwise the call ends and says what it lacks.
pub const HOST_NODES: u32 = 2;
/// Keep where a row was found, for as long as the state's root is the same.
pub const MEMO: u32 = 4;
/// Put the new root of the topic below into the state, and give the new root of the whole.
pub const ROOTS: u32 = 8;
/// For measuring only: take nodes without checking them.
pub const UNCHECKED: u32 = 16;
/// For measuring only: `commit` makes the nodes above each value anew, as if it were alone.
pub const APART: u32 = 32;

pub static mut MODE: u32 = HOST_NODES;
#[inline(always)]
pub fn mode(bit: u32) -> bool {
    unsafe { MODE & bit != 0 }
}

pub const IN: usize = 1 << 18;
pub static mut INPUT: [u8; IN] = [0; IN];
pub static mut OUTPUT: [u8; IN] = [0; IN];
/// What goes to the program below and what comes back.
pub static mut DOWN: [u8; IN] = [0; IN];
pub static mut BACK: [u8; IN] = [0; IN];

/// Counted, not timed: compressions, nodes stepped over, rows looked up, nodes taken in, rows found by `MEMO`.
#[repr(C)]
pub struct Counts {
    pub hashes: u32,
    pub steps: u32,
    pub rows: u32,
    pub nodes: u32,
    pub kept: u32,
}
pub static mut COUNTS: Counts = Counts { hashes: 0, steps: 0, rows: 0, nodes: 0, kept: 0 };

// What the host calls in every module
#[no_mangle]
pub extern "C" fn input() -> *mut u8 {
    unsafe { INPUT.as_mut_ptr() }
}
#[no_mangle]
pub extern "C" fn output() -> *mut u8 {
    unsafe { OUTPUT.as_mut_ptr() }
}
#[no_mangle]
pub extern "C" fn counts() -> *mut Counts {
    unsafe { &mut COUNTS }
}
#[no_mangle]
pub extern "C" fn set_mode(mode: u32) {
    unsafe { MODE = mode }
}
/// Forget every node.
#[no_mangle]
pub extern "C" fn forget() {
    nodes::forget()
}
/// Take the nodes that lie in the input: tag, length, content, each padded to four bytes.
#[no_mangle]
pub extern "C" fn take(len: u32) {
    nodes::take(unsafe { &INPUT[..len as usize] })
}
/// Where the nodes lie that were made or taken since the last time, in the module's own form (nodes.rs): the place in the high half, bytes in the low.
#[no_mangle]
pub extern "C" fn fresh() -> u64 {
    nodes::fresh()
}
static mut CHANGES: [nodes::Change; 1000] = [nodes::Change { place: [0; 8], value: None }; 1000];
/// Put many values, at most 1,000, at once into one map: its top (32), a table (1), a number (4), and for each its key and value with their lengths (1) before them.
/// The new top lies in the output; 0: a call lacks something, or a key isn't there.
#[no_mangle]
pub extern "C" fn commit(len: u32) -> u32 {
    let mut r = bytes::Reader::new(unsafe { &INPUT[..len as usize] });
    let (top, table, n) = (r.digest(), r.u8(), r.u32());
    let Ok(at) = nodes::top(&top) else { return 0 };
    let changes = unsafe { &mut CHANGES[..n as usize] };
    for c in changes.iter_mut() {
        *c = nodes::Change { place: nodes::place_of(table, r.name()), value: Some(r.name()) };
    }
    let at = if mode(APART) {
        changes.iter_mut().try_fold(at, |at, c| nodes::replace(at, core::slice::from_mut(c)).ok().flatten())
    } else {
        nodes::replace(at, changes).ok().flatten()
    };
    let Some(at) = at else { return 0 };
    bytes::Writer::new(unsafe { &mut OUTPUT }).digest(nodes::digest(at));
    1
}
/// For measuring: nothing.
#[no_mangle]
pub extern "C" fn nothing(len: u32) -> u32 {
    len
}
/// For measuring: so many compressions.
#[no_mangle]
pub extern "C" fn spin(n: u32) -> u32 {
    let (mut cv, block) = ([1u32; 8], [7u32; 16]);
    for _ in 0..n {
        cv = hash::compress(&cv, &block, 64, 11);
    }
    cv[0]
}
/// For measuring: look up again the rows of the last call.
#[no_mangle]
pub extern "C" fn again() -> u32 {
    nodes::again()
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}
