//! What `logic.wasm` offers (docs/HOMOMORPHIC_LOGIC.md §7). It imports nothing and draws nothing: seeds and coins come from the caller.
//!
//! The host asks for room with `logic_alloc`, writes there, and calls with pointer and length. 0 is done, below 0 a code of `Refused`. An answer lies at `logic_out_ptr` until the next call.
//! Several things in one input stand one after the other, each but the last behind its length (`u32`, lowest byte first).
//!
//! | Call | Takes | Answers |
//! |---|---|---|
//! | `logic_key` | seed, 32 bytes | the evaluation key |
//! | `logic_seal` | seed, coins, circuit, values of 8 bytes each | sealed inputs |
//! | `logic_open` | seed, circuit, sealed inputs, output | values of 8 bytes each |
//! | `logic_load` | an evaluation key, for all runs after it | |
//! | `logic_begin` | circuit, sealed inputs | |
//! | `logic_step(most)` | | returns how many gates are left |
//! | `logic_output` | | the output |

use crate::circuit::Circuit;
use crate::key::{EvaluationKey, Secret};
use crate::run::Run;
use crate::Refused;

type Result<T> = core::result::Result<T, Refused>;

/// What is there between calls: only what whoever computes has, and never a secret.
#[derive(Default)]
pub struct Host {
    key: Option<EvaluationKey>,
    run: Option<Run>,
}

/// `K` things out of one input.
fn parts<const K: usize>(mut input: &[u8]) -> Option<[&[u8]; K]> {
    let mut out = [&[][..]; K];
    for (i, part) in out.iter_mut().enumerate() {
        if i == K - 1 {
            *part = input;
            break;
        }
        let (length, rest) = input.split_first_chunk::<4>()?;
        (*part, input) = rest.split_at_checked(u32::from_le_bytes(*length) as usize)?;
    }
    Some(out)
}
fn secret(seed: &[u8]) -> Result<Secret> {
    Ok(Secret::new(seed.try_into().map_err(|_| Refused::Order)?))
}
fn numbers(values: &[u64]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

pub fn key(input: &[u8]) -> Result<Vec<u8>> {
    Ok(secret(input)?.evaluation_key())
}
pub fn seal(input: &[u8]) -> Result<Vec<u8>> {
    let [seed, coins, circuit, values] = parts(input).ok_or(Refused::Order)?;
    let (words, rest) = values.as_chunks::<8>();
    if !rest.is_empty() {
        return Err(Refused::Value);
    }
    let values: Vec<u64> = words.iter().map(|v| u64::from_le_bytes(*v)).collect();
    secret(seed)?.seal(&Circuit::read(circuit)?, &values, coins.try_into().map_err(|_| Refused::Order)?)
}
pub fn open(input: &[u8]) -> Result<Vec<u8>> {
    let [seed, circuit, sealed, output] = parts(input).ok_or(Refused::Order)?;
    Ok(numbers(&secret(seed)?.open(&Circuit::read(circuit)?, sealed, output)?))
}

impl Host {
    pub fn load(&mut self, input: &[u8]) -> Result<()> {
        // First let go of the old one: each takes some 90 MB
        (self.key, self.run) = (None, None);
        self.key = Some(EvaluationKey::read(input)?);
        Ok(())
    }
    pub fn begin(&mut self, input: &[u8]) -> Result<()> {
        self.run = None;
        let [circuit, sealed] = parts(input).ok_or(Refused::Order)?;
        self.run = Some(Run::new(self.key.as_ref().ok_or(Refused::Order)?, Circuit::read(circuit)?, sealed)?);
        Ok(())
    }
    pub fn step(&mut self, most: u32) -> Result<usize> {
        match (&self.key, &mut self.run) {
            (Some(key), Some(run)) => run.step(key, most as usize),
            _ => Err(Refused::Order),
        }
    }
    pub fn output(&self) -> Result<Vec<u8>> {
        self.run.as_ref().ok_or(Refused::Order)?.output()
    }
}

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod exports {
    use super::{Host, Result};
    use core::ptr;
    use std::sync::{LazyLock, Mutex, MutexGuard};

    static HOST: LazyLock<Mutex<Host>> = LazyLock::new(Mutex::default);
    static OUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

    /// A panic ends the module, so nobody finds a lock poisoned
    fn locked<T>(of: &'static Mutex<T>) -> MutexGuard<'static, T> {
        of.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Seeds and numbers pass through these buffers. Written in a way that the compiler has to keep.
    fn wipe(b: &mut [u8]) {
        for b in b {
            // Safe: `b` is a valid reference
            unsafe { ptr::write_volatile(b, 0) }
        }
    }
    fn answer(said: Result<Vec<u8>>) -> i32 {
        let (bytes, code) = match said {
            Ok(bytes) => (bytes, 0),
            Err(why) => (Vec::new(), why.code()),
        };
        let mut out = locked(&OUT);
        wipe(&mut out);
        *out = bytes;
        code
    }
    /// Safe as long as the host gives what `logic_alloc` gave: nothing else writes there during the call, as the module has one thread
    fn given(ptr: u32, len: u32) -> &'static [u8] {
        unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn logic_alloc(len: u32) -> u32 {
        Box::into_raw(vec![0u8; len as usize].into_boxed_slice()) as *mut u8 as u32
    }
    /// Gives back what `logic_alloc` gave for the same `len`, wiped. To be called once for each.
    #[unsafe(no_mangle)]
    pub extern "C" fn logic_free(ptr: u32, len: u32) {
        // Safe as long as the host keeps to the line above: this is the box that `logic_alloc` let go of
        let mut b = unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(ptr as *mut u8, len as usize)) };
        wipe(&mut b);
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn logic_out_ptr() -> u32 {
        locked(&OUT).as_ptr() as u32
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn logic_out_len() -> u32 {
        locked(&OUT).len() as u32
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn logic_key(ptr: u32, len: u32) -> i32 {
        answer(super::key(given(ptr, len)))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn logic_seal(ptr: u32, len: u32) -> i32 {
        answer(super::seal(given(ptr, len)))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn logic_open(ptr: u32, len: u32) -> i32 {
        answer(super::open(given(ptr, len)))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn logic_load(ptr: u32, len: u32) -> i32 {
        answer(locked(&HOST).load(given(ptr, len)).map(|()| Vec::new()))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn logic_begin(ptr: u32, len: u32) -> i32 {
        answer(locked(&HOST).begin(given(ptr, len)).map(|()| Vec::new()))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn logic_step(most: u32) -> i32 {
        match locked(&HOST).step(most) {
            Ok(left) => i32::try_from(left).unwrap_or(i32::MAX),
            Err(why) => why.code(),
        }
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn logic_output() -> i32 {
        answer(locked(&HOST).output())
    }
}
