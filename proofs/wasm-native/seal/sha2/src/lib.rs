//! SHA-256 for a module that closes runs: `chronolog_proc.sha256` is one instruction of the machine there, over one block.
#![no_std]

pub use digest::{self, Digest};
use digest::{FixedOutput, HashMarker, Output, OutputSizeUser, Update, consts::U32};

#[link(wasm_import_module = "chronolog_proc")]
unsafe extern "C" {
    fn sha256(state: *mut [u32; 8], space: u32, block: *const [u8; 64]) -> i32;
}

/// `Space::OwnMemory` of the machine.
const OWN_MEMORY: u32 = 9;

/// As the instruction wants it: the state at a multiple of 32 bytes, and the block at one of 64.
#[derive(Clone)]
#[repr(C, align(64))]
struct Hash {
    block: [u8; 64],
    state: [u32; 8],
}

#[derive(Clone)]
pub struct Sha256 {
    hash: Hash,
    len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        let state = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
        Self { hash: Hash { state, block: [0; 64] }, len: 0 }
    }
}

impl Update for Sha256 {
    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let at = (self.len % 64) as usize;
            let (now, later) = data.split_at(data.len().min(64 - at));
            self.hash.block[at..at + now.len()].copy_from_slice(now);
            self.len += now.len() as u64;
            data = later;
            if self.len.is_multiple_of(64) {
                // SAFETY: the instruction reads and writes only `Hash`, which lies as it wants
                unsafe { sha256(&mut self.hash.state, OWN_MEMORY, &self.hash.block) };
            }
        }
    }
}
impl OutputSizeUser for Sha256 {
    type OutputSize = U32;
}
impl FixedOutput for Sha256 {
    fn finalize_into(mut self, out: &mut Output<Self>) {
        let bits = self.len * 8;
        let zeros = 63 - (self.len as usize + 8) % 64;
        let mut end = [0; 72];
        end[0] = 0x80;
        end[zeros + 1..zeros + 9].copy_from_slice(&bits.to_be_bytes());
        Update::update(&mut self, &end[..zeros + 9]);
        for (o, w) in out.chunks_mut(4).zip(self.hash.state) {
            o.copy_from_slice(&w.to_be_bytes());
        }
    }
}
impl HashMarker for Sha256 {}
