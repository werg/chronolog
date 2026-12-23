//! Loads a list of words once, and then says of a text how many of its words are in the list.
use std::cell::RefCell;
use std::collections::BTreeMap;

thread_local! {
    static WORDS: RefCell<BTreeMap<String, u32>> = const { RefCell::new(BTreeMap::new()) };
    static ROOM: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

unsafe extern "C" { fn __wasm_call_ctors(); }

/// The run that makes the image: `/inputs/module` is this module, `/inputs/words` the list.
#[unsafe(no_mangle)]
pub extern "C" fn _start() {
    unsafe { __wasm_call_ctors() };
    let text = std::fs::read_to_string("/inputs/words").unwrap();
    WORDS.with_borrow_mut(|all| for word in text.split_whitespace() { *all.entry(word.into()).or_default() += 1 });
    // More than one page grows, and most of it is empty again
    drop(std::hint::black_box(vec![1u8; 3 << 20]));
    if let Err(e) = chronolog_self_image::write("inputs/module", "out/output") {
        eprintln!("{e}");
        std::process::exit(1)
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn room(size: usize) -> *mut u8 {
    ROOM.with_borrow_mut(|it| { *it = vec![0; size]; it.as_mut_ptr() })
}

/// How many words of the text in the room are in the list. Each one found is counted, so a second question sees the first.
#[unsafe(no_mangle)]
pub extern "C" fn known() -> u32 {
    let text = String::from_utf8(ROOM.take()).unwrap();
    WORDS.with_borrow_mut(|all| text.split_whitespace().filter(|w| all.get_mut(*w).is_some_and(|n| { *n += 1; true })).count() as u32)
}

/// How often the word in the room was in the list or asked for.
#[unsafe(no_mangle)]
pub extern "C" fn times() -> u32 {
    let word = String::from_utf8(ROOM.take()).unwrap();
    WORDS.with_borrow(|all| all.get(&word).copied().unwrap_or(0))
}
