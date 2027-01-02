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

/// Most tolerances that one domain offers.
pub const MOST_OFFERS: usize = 4;
/// What a domain offers to drawn groups: so many are withstood, and so often another try begins. Everybody sees a request's shape and how many tries it has. So where people may only take what is offered, a request shows which
/// offer it is, and not what somebody would have been content with (docs/PRIVATE_COMPUTE.md §12.8).
#[derive(Clone, Copy)]
pub struct Offer { pub colluders: u32, pub dropouts: u32, pub redos: u32 }

/// It withstands at least that.
fn covers(offer: &Offer, wanted: &Withstand) -> bool {
    if offer.colluders < wanted.colluders { return false }
    wanted.dropouts <= offer.dropouts
}
/// Which one somebody takes: the first that withstands what they want. None: no offer does, and then they don't ask, since a request that is refused stands in the log too.
pub fn offered(offers: &[Offer], wanted: &Withstand) -> Option<usize> {
    let mut i = 0;
    while i < offers.len() {
        if covers(&offers[i], wanted) { return Some(i) }
        i += 1;
    }
    None
}
fn is_that(offer: &Offer, s: &Shape, redos: u32) -> bool {
    if offer.colluders != s.c { return false }
    if offer.dropouts != s.d { return false }
    offer.redos == redos
}
/// Whether a request has just the shape and the tries of one of them.
pub fn on_offer(offers: &[Offer], s: &Shape, redos: u32) -> bool {
    let mut i = 0;
    while i < offers.len() {
        if is_that(&offers[i], s, redos) { return true }
        i += 1;
    }
    false
}
