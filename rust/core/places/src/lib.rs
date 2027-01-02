//! Where rules and powers stand in a log, and which of these places lie above which (docs/POWERS.md §2). All above one place stand on one line.
//! `packages/authority/src/place.ts` says the same: both go by `tests/places.json`.
//!
//! A place is `/`, the page and all of it; `*`, all topics; `shop`, a topic and all below it; `shop/*`, only what is below; or a kind, a space and a name
//! (`branch main`, `keys 3f…`), which stands right below `/`, or right below a topic with its name before it (`shop keys 3f…`). No topic has a space in its name,
//! and a place has at most one `*`, at its end.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::vec::Vec;

pub const ROOT: &[u8] = b"/";
pub const TOPICS: &[u8] = b"*";

fn is_topic(place: &[u8]) -> bool {
    place != ROOT && !place.contains(&b' ')
}
/// The topic that a key group or a branch is of: `shop` for `shop keys 3f…`.
fn topic_of(place: &[u8]) -> Option<&[u8]> {
    let at = place.iter().position(|c| *c == b' ')?;
    let rest = &place[at + 1..];
    (rest.starts_with(b"keys ") || rest.starts_with(b"branch ")).then_some(&place[..at])
}
/// Where the name of a binding is judged: there itself, or at its first `*` if it has more (`totals/*` for `totals/*/*`).
pub fn of_name(name: &[u8]) -> &[u8] {
    name.windows(2).position(|two| two == b"/*").map_or(name, |at| &name[..at + 2])
}
/// Whether `place` is `at` or stands above it.
pub fn above(place: &[u8], at: &[u8]) -> bool {
    if place == at || place == ROOT {
        return true;
    }
    if let Some(topic) = topic_of(at) {
        return above(place, topic);
    }
    if !is_topic(at) || !is_topic(place) || at == TOPICS {
        return false;
    }
    if place == TOPICS {
        return true;
    }
    let name = place.strip_suffix(b"*").unwrap_or(place);
    // `shop/` is above `shop/x`, and `shop` above `shop/…`
    at.len() > name.len() && at.starts_with(name) && (name.ends_with(b"/") || at[name.len()] == b'/')
}
/// How far down a place stands: of two that both are above a third, the lower one has the higher number.
pub fn depth(place: &[u8]) -> u32 {
    if place == ROOT {
        0
    } else if let Some(topic) = topic_of(place) {
        depth(topic) + 1
    } else if place == TOPICS || !is_topic(place) {
        1
    } else {
        let parts = place.iter().filter(|c| **c == b'/').count() as u32;
        if place.ends_with(b"/*") { 2 * parts + 1 } else { 2 * parts + 2 }
    }
}
/// All that stands above `at`, from `/` down, and itself last.
pub fn way(at: &[u8]) -> Vec<Vec<u8>> {
    if let Some(topic) = topic_of(at) {
        let mut w = way(topic);
        w.push(at.to_vec());
        return w;
    }
    let mut w = alloc::vec![ROOT.to_vec()];
    if at == ROOT {
        return w;
    }
    if is_topic(at) && at != TOPICS {
        w.push(TOPICS.to_vec());
        for (i, c) in at.iter().enumerate() {
            if *c == b'/' {
                w.push(at[..i].to_vec());
                if &at[i..] != b"/*" {
                    w.push([&at[..i], b"/*"].concat());
                }
            }
        }
    }
    w.push(at.to_vec());
    w
}
