//! The state tree for a JavaScript host (packages/state-tree drives it), without imports. The host asks for room with `input`, writes a call's bytes
//! there, and reads what comes back at `output`. Trees are numbers; the host gives each back with `release`.
//!
//! A call gives a tree or a kind (0 and up), or why not: -1 a part was not handed over (its digest is the output), -2 a witness is refused, -3 an
//! edit makes no sense, -4 the bytes are no value (the output is the reason).
//!
//! In calls: `salts` is a byte 0, or 1 and 32 bytes (`Salted`); a path is a count (2) and for each step its length (4) and bytes.
#![allow(static_mut_refs)]

use chronolog_tree::{Answer, Error, Limits, Result, Store};
#[cfg(feature = "change")]
use chronolog_tree::{Edit, Salted, What};

struct State {
    store: Store,
    input: Vec<u8>,
    output: Vec<u8>,
}
static mut STATE: Option<State> = None;

/// One call at a time: a module has one thread, and no call goes back into it.
fn state() -> &'static mut State {
    unsafe { STATE.get_or_insert_with(|| State { store: Store::new(), input: Vec::new(), output: Vec::new() }) }
}

struct Args<'a>(&'a [u8]);

impl<'a> Args<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        let some = self.0.get(..size).ok_or(Error::Edit("a call that ends too early"))?;
        self.0 = &self.0[size..];
        Ok(some)
    }
    fn size(&mut self) -> Result<usize> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as usize)
    }
    fn path(&mut self) -> Result<Vec<Vec<u8>>> {
        let steps = u16::from_le_bytes(self.take(2)?.try_into().unwrap());
        (0..steps).map(|_| { let size = self.size()?; Ok(self.take(size)?.to_vec()) }).collect()
    }
    #[cfg(feature = "change")]
    fn salts(&mut self) -> Result<Option<Salted>> {
        if self.take(1)?[0] == 0 {
            return Ok(None);
        }
        Ok(Some(Salted { salt: self.take(16)?.try_into().unwrap(), secret: self.take(16)?.try_into().unwrap() }))
    }
}

fn call(size: usize, run: impl FnOnce(&mut Store, Args, &mut Vec<u8>) -> Result<i32>) -> i32 {
    let State { store, input, output } = state();
    output.clear();
    match run(store, Args(&input[..size]), output) {
        Ok(n) => n,
        Err(e) => {
            let (code, why): (i32, &[u8]) = match &e {
                Error::Missing(digest) => (-1, digest),
                Error::Witness(why) => (-2, why.as_bytes()),
                Error::Edit(why) => (-3, why.as_bytes()),
                Error::Value(why) => (-4, why.as_bytes()),
            };
            output.clear();
            output.extend_from_slice(why);
            code
        }
    }
}

#[no_mangle]
pub extern "C" fn input(size: usize) -> *mut u8 {
    let input = &mut state().input;
    // What a large call needed is given back with the next small one
    if input.len() < size || input.len() > (1 << 20).max(4 * size) {
        *input = vec![0; size];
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

/// `root (32) ‖ witness`, of at most `nodes` nodes.
#[no_mangle]
pub extern "C" fn open(size: usize, nodes: usize) -> i32 {
    call(size, |store, mut args, _| {
        let root = args.take(32)?.try_into().unwrap();
        Ok(store.open_witness(&root, args.0, Limits { bytes: usize::MAX, nodes })? as i32)
    })
}

/// `path`. Gives 0 nothing, 1 a value, 2 a record, 3 a map, 4 a list, 5 a long text, 6 long bytes. The output is the digest, then the bytes or the count (8).
#[no_mangle]
pub extern "C" fn get(tree: u32, size: usize) -> i32 {
    call(size, |store, mut args, out| {
        let path = args.path()?;
        let mut put = |digest: &[u8; 32], bytes: &[u8]| {
            out.extend_from_slice(digest);
            out.extend_from_slice(bytes);
        };
        Ok(match store.get(tree, &path)? {
            Answer::Nothing => 0,
            Answer::Value(digest, bytes) => { put(&digest, bytes); 1 }
            Answer::Record(digest, bytes) => { put(&digest, bytes); 2 }
            Answer::Container(digest, kind, count) => { put(&digest, &count.to_le_bytes()); kind as i32 + 2 }
        })
    })
}

#[no_mangle]
pub extern "C" fn digest(tree: u32) {
    let State { store, output, .. } = state();
    output.clear();
    output.extend_from_slice(&store.digest(tree));
}
#[no_mangle]
pub extern "C" fn release(tree: u32) {
    state().store.release(tree);
}
/// Nodes in use.
#[no_mangle]
pub extern "C" fn nodes() -> usize {
    state().store.nodes()
}

#[cfg(feature = "change")]
mod change {
    use super::*;

    /// `salts ‖ value`
    #[no_mangle]
    pub extern "C" fn build(size: usize) -> i32 {
        call(size, |store, mut args, _| {
            let salts = args.salts()?;
            Ok(store.build(args.0, salts.as_ref())? as i32)
        })
    }

    /// `salts ‖ size of the old value (4) ‖ old value ‖ new value`
    #[no_mangle]
    pub extern "C" fn update(tree: u32, size: usize) -> i32 {
        call(size, |store, mut args, _| {
            let salts = args.salts()?;
            let old = args.size()?;
            let old = args.take(old)?;
            Ok(store.update(tree, old, args.0, salts.as_ref())? as i32)
        })
    }

    /// `salts ‖`, then for each edit `path ‖ 0` (gone), `path ‖ 1 ‖ size (4) ‖ value` or `path ‖ 2 ‖ record (64)`
    #[no_mangle]
    pub extern "C" fn edit(tree: u32, size: usize) -> i32 {
        call(size, |store, mut args, _| {
            let salts = args.salts()?;
            let mut all: Vec<(Vec<Vec<u8>>, What)> = Vec::new();
            while !args.0.is_empty() {
                let path = args.path()?;
                let what = match args.take(1)?[0] {
                    0 => What::Gone,
                    1 => { let size = args.size()?; What::Value(args.take(size)?) }
                    2 => What::Record(args.take(64)?.try_into().unwrap()),
                    _ => return Err(Error::Edit("unknown edit")),
                };
                all.push((path, what));
            }
            let edits: Vec<Edit> = all.iter().map(|(path, what)| Edit { path, what: *what }).collect();
            Ok(store.edit(tree, &edits, salts.as_ref())? as i32)
        })
    }

    /// Notes from here on what is looked into, for `recorded`.
    #[no_mangle]
    pub extern "C" fn record() {
        state().store.start_recording();
    }
    /// `salts`. The output is the witness.
    #[no_mangle]
    pub extern "C" fn recorded(tree: u32, size: usize) -> i32 {
        call(size, |store, mut args, out| {
            let salts = args.salts()?;
            *out = store.recorded(tree, salts.as_ref());
            Ok(0)
        })
    }

    /// The salts of a whole state from its 32-byte key.
    #[no_mangle]
    pub extern "C" fn salts_of(size: usize) -> i32 {
        call(size, |_, mut args, out| {
            let root = Salted::root(args.take(32)?.try_into().unwrap());
            out.extend(root.salt.iter().chain(&root.secret));
            Ok(0)
        })
    }
    /// `salts ‖ path`: the salts of the place there.
    #[no_mangle]
    pub extern "C" fn salts_at(tree: u32, size: usize) -> i32 {
        call(size, |store, mut args, out| {
            let salts = args.salts()?.ok_or(Error::Edit("no salts"))?;
            let at = store.salted_at(tree, &args.path()?, &salts)?;
            out.extend(at.salt.iter().chain(&at.secret));
            Ok(0)
        })
    }
}
