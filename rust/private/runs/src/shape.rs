//! How many seats a group has, from what it is to withstand (docs/PRIVATE_COMPUTE.md §12.7).

/// So many may work together and read nothing, and so many may be away.
#[derive(Clone, Copy)]
pub struct Withstand { pub colluders: u32, pub dropouts: u32 }
/// `n` seats, of which `k` can read, and `2c + 1` have to be there to compute.
#[derive(Clone, Copy)]
pub struct Shape { pub n: u32, pub c: u32, pub d: u32, pub k: u32 }

/// The ring `GR(2^64, 5)` has points for no more.
pub const MOST_SEATS: u32 = 31;

/// None: nobody would be withstood, or it takes more seats than there can be. It never gives less than was asked for.
pub fn shape(w: Withstand) -> Option<Shape> {
    if w.colluders == 0 { return None }
    if w.colluders > MOST_SEATS { return None }
    if w.dropouts > MOST_SEATS { return None }
    let n = 2 * w.colluders + 1 + w.dropouts;
    if n > MOST_SEATS { return None }
    let k = w.colluders + 1;
    Some(Shape { n, c: w.colluders, d: w.dropouts, k })
}

/// How many seats of a group one declared provider may have, where `k` can read: two providers together are still too few.
pub fn provider_cap(k: u32) -> u32 { if k == 0 { 0 } else { (k - 1) / 2 } }

/// How many providers such a group has at least, by that cap. None: no group fills under it.
pub fn providers(s: Shape) -> Option<u32> {
    let cap = provider_cap(s.k);
    if cap == 0 { return None }
    let whole = s.n / cap;
    if s.n % cap == 0 { Some(whole) } else { whole.checked_add(1) }
}
