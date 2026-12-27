//! The calls of a JavaScript host. It asks for room with `input`, which it keeps until it asks again, writes a call's texts there, a zero between them, and reads what comes back at
//! `output`. Views are numbers from 1 on, which last as long as the module. Below 0 is an errno of WASI.
#![allow(static_mut_refs)]
use crate::{At, Refused, View, Want};

struct State {
    views: Vec<View>,
    input: Vec<u8>,
    output: Vec<u8>,
}
static mut STATE: State = State { views: Vec::new(), input: Vec::new(), output: Vec::new() };

/// One call at a time: a module has one thread, and no call goes back into it.
fn state() -> &'static mut State {
    unsafe { &mut STATE }
}
const INVALID: i32 = -28;

/// What the host has written for this call, whose output begins.
fn text(size: usize) -> &'static str {
    state().output.clear();
    std::str::from_utf8(&state().input[..size]).unwrap_or("\0")
}
fn view(number: usize) -> &'static View {
    &state().views[number - 1]
}
fn number(view: View) -> i32 {
    let views = &mut state().views;
    views.push(view);
    views.len() as i32
}
fn say(parts: &[&str]) {
    parts.iter().for_each(|part| state().output.extend_from_slice(part.as_bytes()));
}

#[no_mangle]
pub extern "C" fn input(size: usize) -> *mut u8 {
    let input = &mut state().input;
    if input.len() < size {
        input.resize(size, 0);
    }
    input.as_mut_ptr()
}
#[no_mangle]
pub extern "C" fn output() -> *const u8 {
    state().output.as_ptr()
}
#[no_mangle]
pub extern "C" fn output_size() -> usize {
    state().output.len()
}
#[no_mangle]
pub extern "C" fn whole() -> i32 {
    number(View::whole())
}
#[no_mangle]
pub extern "C" fn scoped(size: usize) -> i32 {
    number(View::scoped(text(size).split_terminator('\0')))
}
#[no_mangle]
pub extern "C" fn read(size: usize) -> i32 {
    View::read(text(size)).map_or(INVALID, number)
}
#[no_mangle]
pub extern "C" fn written(of: usize) {
    state().output.clear();
    say(&[&view(of).text()]);
}
/// 0 where the place may be changed, 1 where not.
#[no_mangle]
pub extern "C" fn at(of: usize, size: usize) -> i32 {
    match view(of).at(text(size)) {
        At::Closed => -76,
        At::Place { path, read_only } => {
            say(&[&path]);
            read_only as i32
        }
    }
}
/// Of a place and a name that it may have.
#[no_mangle]
pub extern "C" fn name_of(of: usize, size: usize) -> i32 {
    let (place, hint) = text(size).split_once('\0').unwrap_or_default();
    view(of).name_of(place, hint).map_or(-44, |name| {
        say(&[&name]);
        0
    })
}
#[no_mangle]
pub extern "C" fn rows(of: usize) -> usize {
    view(of).rows()
}
/// 1: something is mounted there. 2: and below it.
#[no_mangle]
pub extern "C" fn mounted(of: usize, size: usize) -> i32 {
    let (there, below) = view(of).mounted(text(size));
    there as i32 | (below as i32) << 1
}
/// Pairs of a name and a place.
#[no_mangle]
pub extern "C" fn listed(of: usize, size: usize) {
    view(of).listed(text(size)).for_each(|(name, place)| say(&[name, "\0", place, "\0"]));
}
/// Three texts for each: a name, a place, and `r` or `w`.
#[no_mangle]
pub extern "C" fn mounts(of: usize) {
    state().output.clear();
    view(of).mounts().for_each(|(name, place, read_only)| say(&[&name, "\0", place, "\0", if read_only { "r" } else { "w" }, "\0"]));
}
#[no_mangle]
pub extern "C" fn own(of: usize) -> i32 {
    number(view(of).own())
}
/// Three texts for each mount: `K`, `B` or `P`, and `r` after it for read-only; the name; the number, the name it is bound from, or the place.
#[no_mangle]
pub extern "C" fn next(of: usize, size: usize) -> i32 {
    let texts: Vec<&str> = text(size).split_terminator('\0').collect();
    let wants: Option<Vec<Want>> = texts.chunks(3).map(|want| {
        let [kind, at, what] = *want else { return None };
        let (at, what, read_only): (String, String, bool) = (at.to_owned(), what.to_owned(), kind.ends_with('r'));
        Some(match kind.trim_end_matches('r') {
            "K" => Want::Keep { mount: what.parse().ok()?, at, read_only },
            "B" => Want::Bind { at, from: what, read_only },
            "P" => Want::Private { at, place: what },
            _ => return None,
        })
    }).collect();
    match wants.ok_or(Refused::Invalid).and_then(|wants| view(of).next(&wants)) {
        Ok(view) => number(view),
        Err(Refused::Invalid) => INVALID,
        Err(Refused::Full) => -51,
    }
}
