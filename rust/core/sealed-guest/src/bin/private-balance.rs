//! A balance that only its owner knows. Asked for `<amount>`, 8 bytes, it takes that much away and says how much: that there was enough is what the proof is for.
#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
extern crate alloc;
use alloc::{format, vec::Vec};
use chronolog_sealed_guest::state::{advance, amount};

fn answer(_args: &[Vec<u8>], input: &[u8]) -> Result<Vec<u8>, &'static str> {
    advance(input, |state, asks| {
        let (has, takes) = amount(state).zip(amount(asks)).ok_or("private-balance:input")?;
        let left = has.checked_sub(takes).ok_or("private-balance:too_little")?;
        Ok((left.to_le_bytes().to_vec(), format!("{{\"taken\":\"{takes}\"}}")))
    })
}
chronolog_sealed_guest::start!(answer);
