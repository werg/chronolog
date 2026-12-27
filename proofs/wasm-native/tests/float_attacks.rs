//! Rows of the float chips that a prover could make and the reference wouldn't: each is refused by one constraint, which nothing else covers.

use chronolog_wasm_native::{chip::Chip, float};

fn sums() -> (Chip, chronolog_wasm_native::chip::Lin) {
    let mut c = Chip::new("float sums");
    let [_on, a, b, k] = std::array::from_fn(|_| c.input());
    let found = c.input_or(float::find_sum(0, 0, 0));
    let [out, _] = float::sum(&mut c, &a, &b, &k, &found);
    (c, out)
}

/// A digit of how far something is moved, as the prover gives it: three bits and their products.
fn digit(v: u64) -> u64 {
    let [a, b, c] = [v & 1, v >> 1 & 1, v >> 2 & 1];
    v | (a & b) << 3 | (a & c) << 4 | (b & c) << 5 | (a & b & c) << 6
}

/// The sum of the two least numbers that aren't zero is twice the least. Moved up all the way, as if it were normal, its exponent less one is below 0, and it would be 12 bits of
/// 4,045: infinity. Only "the exponent is not below 0" says no.
#[test]
fn a_sum_too_small_for_its_exponent_is_no_infinity() {
    let (chip, out) = sums();
    let (a, b, k) = (1, 1, float::sum::F64);
    let honest = float::find_sum(a, b, k);
    let columns = chip.fill(&[1, a, b, k, honest], 0);
    assert_eq!(chip.broken_bits(&columns, 0), 0);
    assert_eq!(columns.eval(&out, 0), 2);

    // Up by 52 in place of 1: digits 4 and 6; the exponent 1 - 52 in 12 bits; too large, and so infinite
    let up = digit(52 & 7) | digit(52 >> 3) << 7;
    let mut found = honest & !(((1 << 14) - 1) << 14) | up << 14;
    found = found & !(((1 << 12) - 1) << 31) | ((1u64 << 12) + 1 - 52) << 31;
    found |= 3 << 45;
    let columns = chip.fill(&[1, a, b, k, found], 0);
    assert_eq!(columns.eval(&out, 0), 0x7ff0_0000_0000_0000);
    assert_eq!(
        chip.broken_bits(&columns, 0),
        1,
        "one constraint, and only that one"
    );
}

/// Two infinities of a sign are equal, and have no difference. Both hang on one bit: that a difference is asked for, and not a comparison.
#[test]
fn infinities_are_equal_and_have_no_difference() {
    let (chip, out) = sums();
    let inf = f64::INFINITY.to_bits();
    let nan = f64::NAN.to_bits();
    // No difference, no sum, not a number, equal; and that it was asked for and holds
    let [without, no_sum, no_number, equal] = [29, 30, 47, 54].map(|i| 1u64 << i);
    let asked = 1 << 56 | 1 << 63;
    let change = without | no_sum | no_number | equal;
    let compare = float::sum::compare(float::sum::EQUAL, false);
    for (k, honest, change, lie) in [
        (compare, 1, change | asked, 0),
        (float::sum::SUB, nan, change, inf),
    ] {
        let found = float::find_sum(inf, inf, k);
        let columns = chip.fill(&[1, inf, inf, k, found], 0);
        assert_eq!(chip.broken_bits(&columns, 0), 0);
        assert_eq!(columns.eval(&out, 0), honest);
        let columns = chip.fill(&[1, inf, inf, k, found ^ change], 0);
        assert_eq!(columns.eval(&out, 0), lie);
        assert_eq!(
            chip.broken_bits(&columns, 0),
            1,
            "one constraint, and only that one"
        );
    }
}
