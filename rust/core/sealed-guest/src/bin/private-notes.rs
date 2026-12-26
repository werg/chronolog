//! Amounts that change hands without anybody seeing how much, from whom or to whom. As much comes out as went in, less what leaves the topic, which it says.
#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
extern crate alloc;
use alloc::{format, vec::Vec};
use chronolog_sealed_guest::state::{amount, spend};

fn sum<'a>(mut values: impl Iterator<Item = &'a [u8]>) -> Option<u64> {
    values.try_fold(0u64, |all, one| all.checked_add(amount(one)?))
}
fn answer(_args: &[Vec<u8>], input: &[u8]) -> Result<Vec<u8>, &'static str> {
    spend(input, |spent, made, asks| {
        let leaves = amount(asks).ok_or("private-notes:input")?;
        let went_in = sum(spent.iter().copied()).ok_or("private-notes:amount")?;
        let comes_out = sum(made.iter().map(|m| m.value)).and_then(|all| all.checked_add(leaves)).ok_or("private-notes:amount")?;
        if spent.is_empty() || went_in != comes_out {
            return Err("private-notes:sum");
        }
        Ok(format!("{{\"leaves\":\"{leaves}\"}}"))
    })
}
chronolog_sealed_guest::start!(answer);
