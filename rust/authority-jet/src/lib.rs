//! Deterministic pure-WASM Rust authority jet (§5.2, §12.1).
//!
//! - Zero external imports (pure computation over linear memory)
//! - Zero randomized hashing (`BTreeSet` / `BTreeMap` only; deterministic order)
//! - Zero SIMD, zero threads, declared `--max-memory`
//! - One general stratified Datalog evaluator over the `CDLG\x01` binary IR compiled by
//!   `packages/datalog/src/wasm-jet.ts`; there is no hand-written per-ruleset evaluator. Standard
//!   rulesets (`STANDARD_JET_AUTHORITY_RULES`, the presets) are ordinary programs in that IR.
//! - Where it cannot reproduce `reference.ts` (i128 overflow, ordering records) it refuses with a
//!   deterministic error code instead of diverging.

mod engine;
mod val;

use std::cell::RefCell;

thread_local! {
    static INPUT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static OUTPUT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[no_mangle]
pub extern "C" fn jet_alloc_input(len: usize) -> *mut u8 {
    INPUT_BUF.with(|buf| {
        let mut b = buf.borrow_mut();
        b.clear();
        b.resize(len, 0);
        b.as_mut_ptr()
    })
}

#[no_mangle]
pub extern "C" fn jet_output_ptr() -> *const u8 {
    OUTPUT_BUF.with(|buf| buf.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn jet_output_len() -> usize {
    OUTPUT_BUF.with(|buf| buf.borrow().len())
}

/// Input: a `CDLG\x01` program + facts buffer. Output: `D` (derived tuple), `CHECK` and `USAGE`
/// lines. Returns 0, or a negative error code (`-1` malformed input, `val::ERR_*` refusals).
#[no_mangle]
pub extern "C" fn jet_evaluate() -> i32 {
    let out = INPUT_BUF.with(|buf| {
        let b = buf.borrow();
        if b.starts_with(engine::MAGIC) {
            engine::evaluate_program_bin(&b)
        } else {
            Err(-1)
        }
    });
    match out {
        Ok(res) => {
            OUTPUT_BUF.with(|buf| {
                *buf.borrow_mut() = res.into_bytes();
            });
            0
        }
        Err(code) => code,
    }
}

#[cfg(test)]
mod tests {
    use crate::val::{encode_canonical, record_len, Val};

    fn enc(v: &Val) -> Vec<u8> {
        let mut out = Vec::new();
        assert!(encode_canonical(v, &mut out));
        out
    }

    #[test]
    fn canonical_encoding_matches_values_ts() {
        assert_eq!(enc(&Val::Null), vec![0x81, 0x00]);
        assert_eq!(enc(&Val::Bool(true)), vec![0x82, 0x01, 0xf5]);
        assert_eq!(enc(&Val::Int(1)), vec![0x82, 0x02, 0x01]);
        assert_eq!(enc(&Val::Int(-1)), vec![0x82, 0x02, 0x20]);
        assert_eq!(enc(&Val::Int(500)), vec![0x82, 0x02, 0x19, 0x01, 0xf4]);
        // 2^64 needs a positive bignum (tag 2) with a 9-byte magnitude.
        let big = enc(&Val::Int(1i128 << 64));
        assert_eq!(&big[..4], &[0x82, 0x02, 0xc2, 0x49]);
        assert_eq!(
            enc(&Val::Str("ab".into())),
            vec![0x82, 0x04, 0x62, b'a', b'b']
        );
        let tuple = enc(&Val::Tuple(vec![Val::Int(1), Val::Int(2)]));
        assert_eq!(&tuple[..3], &[0x82, 0x06, 0xa2]);
        assert_eq!(record_len(&tuple), Some(2));
    }
}
