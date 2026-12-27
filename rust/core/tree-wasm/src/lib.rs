//! The state tree for a JavaScript host (packages/state-tree drives it), without imports. The host asks for room with `input`, writes a call's bytes
//! there, and reads what comes back at `output`. Trees are numbers; the host gives each back with `release`.
//!
//! A call gives a tree or a kind (0 and up), or why not: -1 a part was not handed over (its digest is the output), -2 a witness is refused, -3 an
//! edit makes no sense, -4 the bytes are no value, -5 a witness would show neighbours, -6 there is no room (the output is the reason),
//! -7 none of the state keys opens a place (its digest is the output).
//!
//! In calls: a path is a count (4) and for each step its length (4) and bytes; a key is a secret and an inside (32 each); state keys are a count (4) and that
//! many keys, the oldest first. A call whose bytes are not all
//! read is an error, and nothing of it is done.
#![allow(static_mut_refs)]

use chronolog_tree::{seat, Answer, Error, Limits, Result, Store};
#[cfg(feature = "change")]
use chronolog_tree::{Edit, EditKeys, Key, Keys, StateKeys, What};
#[cfg(feature = "change")]
use chronolog_tree::nodes::{Differ, Link, Listed, Node, Nodes, Whole};

struct State {
    store: Store,
    input: Vec<u8>,
    output: Vec<u8>,
    #[cfg(feature = "change")]
    nodes: Vec<Option<Nodes>>,
}
static mut STATE: Option<State> = None;

/// One call at a time: a module has one thread, and no call goes back into it.
fn state() -> &'static mut State {
    unsafe { STATE.get_or_insert_with(|| State {
        store: Store::new(), input: Vec::new(), output: Vec::new(),
        #[cfg(feature = "change")]
        nodes: Vec::new(),
    }) }
}

struct Args<'a>(&'a [u8]);

impl<'a> Args<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        let some = self.0.get(..size).ok_or(Error::Edit("a call that ends too early"))?;
        self.0 = &self.0[size..];
        Ok(some)
    }
    fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.0)
    }
    fn size(&mut self) -> Result<usize> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as usize)
    }
    fn path(&mut self) -> Result<Vec<Vec<u8>>> {
        let steps = self.size()?;
        (0..steps)
            .map(|_| {
                let size = self.size()?;
                let step = self.take(size)?;
                let mut own = Vec::new();
                own.try_reserve_exact(size).map_err(|_| Error::Memory)?;
                own.extend_from_slice(step);
                Ok(own)
            })
            .collect()
    }
}

/// Reads all of a call's bytes, and only then runs it.
fn call<'a, T>(size: usize, read: impl FnOnce(&mut Args<'a>) -> Result<T>, run: impl FnOnce(&mut Store, T, &mut Vec<u8>) -> Result<i32>) -> i32 {
    let State { store, input, output, .. } = state();
    output.clear();
    let mut args = Args(&input[..size]);
    let read = read(&mut args).and_then(|read| if args.0.is_empty() { Ok(read) } else { Err(Error::Edit("a call with bytes that nobody reads")) });
    match read.and_then(|read| run(store, read, output)) {
        Ok(n) => n,
        Err(e) => {
            let (code, why): (i32, &[u8]) = match &e {
                Error::Missing(digest) => (-1, digest),
                Error::Witness(why) => (-2, why.as_bytes()),
                Error::Edit(why) => (-3, why.as_bytes()),
                Error::Value(why) => (-4, why.as_bytes()),
                Error::Neighbour => (-5, b"it would show entries that nobody asked for"),
                Error::Memory => (-6, b"there is no room for it"),
                Error::Key(digest) => (-7, digest),
            };
            output.clear();
            output.extend_from_slice(why);
            code
        }
    }
}

/// Room for a call of `size` bytes, or 0 if there is none.
#[no_mangle]
pub extern "C" fn input(size: usize) -> *mut u8 {
    let input = &mut state().input;
    // What a large call needed is given back with the next small one
    if input.len() < size || input.len() > (1 << 20).max(4 * size) {
        *input = Vec::new();
        if input.try_reserve_exact(size).is_err() {
            return core::ptr::null_mut();
        }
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

/// `root (32) ‖ witness`, of at most `nodes` nodes.
#[no_mangle]
pub extern "C" fn open(size: usize, nodes: usize) -> i32 {
    call(
        size,
        |args| Ok((args.take(32)?.try_into().unwrap(), args.rest())),
        |store, (root, witness), _| Ok(store.open_witness(&root, witness, Limits { bytes: usize::MAX, nodes })? as i32),
    )
}

/// `path`. Gives 0 nothing, 1 a value, 2 a record, 3 a map, 4 a list, 5 a long text, 6 long bytes. The output is the digest, then the bytes or the count (8).
#[no_mangle]
pub extern "C" fn get(tree: u32, size: usize) -> i32 {
    call(size, |args| args.path(), |store, path, out| {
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

/// `the seat's record (64) ‖ device (32) ‖ cohort (4) ‖ end (4) ‖ two slots`. Gives 1 if the seat has this device and this cohort until then, and 0 if not.
#[no_mangle]
pub extern "C" fn seated(size: usize) -> i32 {
    call(
        size,
        |args| Ok((args.take(64)?, args.take(32)?.try_into().unwrap(), args.size()? as u32, args.size()? as u32, args.rest())),
        |_, (record, device, cohort, until, slots), _| {
            let slots = seat::read_slots(slots).ok_or(Error::Witness("these are not two slots of a seat"))?;
            Ok(seat::in_slots(&record[32..].try_into().unwrap(), &slots, &device, cohort, until) as i32)
        },
    )
}

/// `record (64) ‖ device (32) ‖ cohort (4) ‖ end (4) ‖ flags (1) ‖ [subject (32)] ‖ [handle (32)] ‖ slots`.
/// Gives 1 if the seat commits to this device, cohort until then, and every requested subject/handle digest; 0 if not.
#[no_mangle]
pub extern "C" fn seated_bound(size: usize) -> i32 {
    call(
        size,
        |args| {
            let record = args.take(64)?;
            let device: [u8; 32] = args.take(32)?.try_into().unwrap();
            let cohort = args.size()? as u32;
            let until = args.size()? as u32;
            let flags = args.take(1)?[0];
            if flags & !3 != 0 {
                return Err(Error::Edit("unknown seat binding flags"));
            }
            let subject: Option<[u8; 32]> = if flags & 1 != 0 { Some(args.take(32)?.try_into().unwrap()) } else { None };
            let handle: Option<[u8; 32]> = if flags & 2 != 0 { Some(args.take(32)?.try_into().unwrap()) } else { None };
            Ok((record, device, cohort, until, subject, handle, args.rest()))
        },
        |_, (record, device, cohort, until, subject, handle, slots), _| {
            let expected = 2 + usize::from(subject.is_some()) + usize::from(handle.is_some());
            let slots = seat::read_slots_n(slots, expected).ok_or(Error::Witness("these are not the asked slots of a seat"))?;
            Ok(seat::in_slots_bound(&record[32..].try_into().unwrap(), &slots, &device, cohort, until, subject.as_ref(), handle.as_ref()) as i32)
        },
    )
}

#[cfg(feature = "change")]
mod change {
    use super::*;
    use chronolog_tree::seat::Person;

    impl<'a> Args<'a> {
        /// `fact (32) ‖ seat (4) ‖ count (4) ‖ devices (32 each) ‖ count (4) ‖ cohorts (number, end: 4 each) ‖ flags (1) ‖ [subject (32)] ‖ [handle (32)]`, devices and cohorts in ascending order.
        fn person(&mut self) -> Result<Person> {
            let (fact, seat) = (self.take(32)?.try_into().unwrap(), self.size()? as u32);
            let some = |count: usize| if count > 1 << 10 { Err(Error::Edit("a seat with more than 1,024 slots")) } else { Ok(count) };
            let devices = (0..some(self.size()?)?).map(|_| Ok(self.take(32)?.try_into().unwrap())).collect::<Result<_>>()?;
            let cohorts = (0..some(self.size()?)?).map(|_| Ok((self.size()? as u32, self.size()? as u32))).collect::<Result<_>>()?;
            let flags = self.take(1)?[0];
            if flags & !3 != 0 {
                return Err(Error::Edit("unknown seat binding flags"));
            }
            let subject = if flags & 1 != 0 { Some(self.take(32)?.try_into().unwrap()) } else { None };
            let handle = if flags & 2 != 0 { Some(self.take(32)?.try_into().unwrap()) } else { None };
            Ok(Person { fact, seat, devices, cohorts, subject, handle })
        }
    }
    const WRONG: Error = Error::Edit("a seat with a device or cohort twice, out of order, or with more than 1,024 slots");

    /// For each seat `the half without a name (64) ‖ person`, to the end. The output has their records, 64 bytes each.
    #[no_mangle]
    pub extern "C" fn seats(size: usize) -> i32 {
        call(
            size,
            |args| {
                let mut all: Vec<([u8; 64], Person)> = Vec::new();
                while !args.0.is_empty() {
                    all.push((args.take(64)?.try_into().unwrap(), args.person()?));
                }
                Ok(all)
            },
            |_, all, out| {
                for (unnamed, person) in &all {
                    out.extend(person.record(unnamed).ok_or(WRONG)?);
                }
                Ok(0)
            },
        )
    }
    /// `device (32) ‖ cohort (4) ‖ include_flags (1) ‖ person`: the slots that show it. Gives 0 if the seat lacks any requested slot.
    #[no_mangle]
    pub extern "C" fn show_seat(size: usize) -> i32 {
        call(
            size,
            |args| {
                let device: [u8; 32] = args.take(32)?.try_into().unwrap();
                let cohort = args.size()? as u32;
                let flags = args.take(1)?[0];
                if flags & !3 != 0 {
                    return Err(Error::Edit("unknown seat binding flags"));
                }
                Ok((device, cohort, flags, args.person()?))
            },
            |_, (device, cohort, flags, person), out| {
                person.slots().ok_or(WRONG)?;
                if flags == 0 {
                    let Some(slots) = person.show(&device, cohort) else { return Ok(0) };
                    *out = seat::slots_bytes(&slots);
                } else {
                    let Some(slots) = person.show_bound(&device, cohort, flags & 1 != 0, flags & 2 != 0) else { return Ok(0) };
                    *out = seat::slots_slice_bytes(&slots);
                }
                Ok(1)
            },
        )
    }

    pub(super) type Change<'a> = (Vec<Vec<u8>>, What<'a>);

    pub(super) enum Given {
        State(StateKeys),
        Edit(EditKeys),
    }
    pub(super) fn keys(given: &Option<Given>) -> Option<Keys<'_>> {
        given.as_ref().map(|given| match given { Given::State(keys) => Keys::State(keys), Given::Edit(keys) => Keys::Edit(keys) })
    }

    impl<'a> Args<'a> {
        pub(super) fn key(&mut self) -> Result<Key> {
            Ok(Key { secret: self.take(32)?.try_into().unwrap(), inside: self.take(32)?.try_into().unwrap() })
        }
        fn state_keys(&mut self) -> Result<StateKeys> {
            let count = self.size()?;
            StateKeys::new(&(0..count).map(|_| self.key()).collect::<Result<Vec<_>>>()?)
        }
        /// `0`, `1 ‖ the state keys` or `2 ‖ size (4) ‖ the keys of the edit (EditKeys::bytes)`; then the edits.
        pub(super) fn keys_and_edits(&mut self) -> Result<(Option<Given>, Vec<Change<'a>>)> {
            let given = match self.take(1)?[0] {
                0 => None,
                1 => Some(Given::State(self.state_keys()?)),
                2 => { let size = self.size()?; Some(Given::Edit(EditKeys::read(self.take(size)?)?)) }
                _ => return Err(Error::Edit("unknown keys")),
            };
            Ok((given, self.edits()?))
        }
        /// For each edit `path ‖ 0` (gone), `path ‖ 1 ‖ size (4) ‖ value`, `path ‖ 2 ‖ record (64)`, or the root of a state of its own, `path ‖ 3 ‖ root (32)` for a public
        /// and `path ‖ 4 ‖ root` for a private one, to the end.
        pub(super) fn edits(&mut self) -> Result<Vec<Change<'a>>> {
            let mut all = Vec::new();
            while !self.0.is_empty() {
                let path = self.path()?;
                let what = match self.take(1)?[0] {
                    0 => What::Gone,
                    1 => { let size = self.size()?; What::Value(self.take(size)?) }
                    2 => What::Record(self.take(64)?.try_into().unwrap()),
                    kind @ (3 | 4) => What::Known { root: self.take(32)?.try_into().unwrap(), private: kind == 4 },
                    _ => return Err(Error::Edit("unknown edit")),
                };
                all.push((path, what));
            }
            Ok(all)
        }
    }
    pub(super) fn edits<'a>(all: &'a [Change<'a>]) -> Vec<Edit<'a>> {
        all.iter().map(|(path, what)| Edit { path, what: *what }).collect()
    }
    fn put(out: &mut Vec<u8>, key: &Key) {
        out.extend(key.secret.iter().chain(&key.inside));
    }

    /// `0 ‖ value`, or `1 ‖ key ‖ value` for a private state.
    #[no_mangle]
    pub extern "C" fn build(size: usize) -> i32 {
        call(
            size,
            |args| Ok((match args.take(1)?[0] { 0 => None, 1 => Some(args.key()?), _ => return Err(Error::Edit("unknown keys")) }, args.rest())),
            |store, (key, value), _| Ok(store.build(value, key.as_ref())? as i32),
        )
    }

    /// Keys and edits. Gives the tree after them.
    #[no_mangle]
    pub extern "C" fn edit(tree: u32, size: usize) -> i32 {
        call(size, |args| args.keys_and_edits(), |store, (given, all), _| Ok(store.edit(tree, &edits(&all), keys(&given))? as i32))
    }
    /// Keys and edits. Gives 1 if the keys cover the edits and 0 if not.
    #[no_mangle]
    pub extern "C" fn covered(tree: u32, size: usize) -> i32 {
        call(size, |args| args.keys_and_edits(), |store, (given, all), _| Ok(store.covered(tree, &edits(&all), keys(&given))? as i32))
    }

    /// Notes from here on what is looked into, for `recorded`.
    #[no_mangle]
    pub extern "C" fn record() {
        state().store.start_recording();
    }
    /// The output is the witness for all since the last `record`; with `neighbours` also if it shows some in a private state.
    #[no_mangle]
    pub extern "C" fn recorded(tree: u32, neighbours: u32) -> i32 {
        call(0, |_| Ok(()), |store, (), out| {
            *out = store.recorded(tree, neighbours != 0)?;
            Ok(0)
        })
    }

    /// A state key of 32 bytes: the key of the root's place.
    #[no_mangle]
    pub extern "C" fn key_of(size: usize) -> i32 {
        call(size, |args| Ok(args.take(32)?.try_into().unwrap()), |_, state_key, out| {
            put(out, &Key::root(&state_key));
            Ok(0)
        })
    }
    /// `state keys ‖ path`: those of the place there, as if it were a state of its own.
    #[no_mangle]
    pub extern "C" fn keys_at(tree: u32, size: usize) -> i32 {
        call(size, |args| Ok((args.state_keys()?, args.path()?)), |store, (keys, path), out| {
            store.keys_at(tree, &path, &keys)?.iter().for_each(|key| put(out, key));
            Ok(0)
        })
    }
    /// `state keys ‖ path`: which of them the place there was last written with, from 0.
    #[no_mangle]
    pub extern "C" fn written_with(tree: u32, size: usize) -> i32 {
        call(size, |args| Ok((args.state_keys()?, args.path()?)), |store, (keys, path), _| Ok(store.written_with(tree, &path, &keys)? as i32))
    }
    /// `state keys ‖ edits`: the keys that these need (EditKeys::bytes).
    #[no_mangle]
    pub extern "C" fn keys_of_edit(tree: u32, size: usize) -> i32 {
        call(size, |args| Ok((args.state_keys()?, args.edits()?)), |store, (keys, all), out| {
            *out = store.keys_of_edit(tree, &edits(&all), &keys)?.bytes();
            Ok(0)
        })
    }
    /// `path ‖ value`. Gives 1 if exactly this value stands there and 0 if not.
    #[no_mangle]
    pub extern "C" fn holds(tree: u32, size: usize) -> i32 {
        call(size, |args| Ok((args.path()?, args.rest())), |store, (path, value), _| Ok(store.holds(tree, &path, value)? as i32))
    }
    /// EditKeys::bytes: their hash.
    #[no_mangle]
    pub extern "C" fn keys_hash(size: usize) -> i32 {
        call(size, |args| EditKeys::read(args.rest()), |_, keys, out| {
            out.extend(keys.hash());
            Ok(0)
        })
    }
}

/// States in nodes (`chronolog_tree::nodes`). A `nodes` is a number too, and its trees are given back with `nodes_release` and not with `release`.
#[cfg(feature = "change")]
mod parts {
    use super::change::{edits, keys};
    use super::*;

    fn at(nodes: u32) -> Result<&'static mut Nodes> {
        state().nodes.get_mut(nodes as usize).and_then(Option::as_mut).ok_or(Error::Edit("no such nodes"))
    }
    impl<'a> Args<'a> {
        fn digest(&mut self) -> Result<[u8; 32]> {
            Ok(self.take(32)?.try_into().unwrap())
        }
    }

    /// Nothing for a public state; for a private one the number of the key to write with (4), then for each key its number (4) and the key. With `states`, states
    /// that stand in this one with nodes of their own can be read here too.
    #[no_mangle]
    pub extern "C" fn nodes_new(states: u32, size: usize) -> i32 {
        call(
            size,
            |args| {
                if args.0.is_empty() {
                    return Ok(Nodes::public());
                }
                let write = args.size()? as u32;
                let mut keys = Vec::new();
                while !args.0.is_empty() {
                    keys.push((args.size()? as u32, args.key()?));
                }
                Nodes::private(&keys, write)
            },
            |_, new, _| {
                let new = if states != 0 { new.with_states() } else { new };
                let all = &mut state().nodes;
                let at = all.iter().position(Option::is_none).unwrap_or(all.len());
                if at == all.len() { all.push(Some(new)) } else { all[at] = Some(new) }
                Ok(at as i32)
            },
        )
    }
    #[no_mangle]
    pub extern "C" fn nodes_free(nodes: u32) {
        if let Some(at) = state().nodes.get_mut(nodes as usize) {
            *at = None;
        }
    }
    /// `root`: its tree, of which nothing is loaded.
    #[no_mangle]
    pub extern "C" fn nodes_open(nodes: u32, size: usize) -> i32 {
        call(size, |args| args.digest(), |store, root, _| Ok(at(nodes)?.open(store, &root)? as i32))
    }
    #[no_mangle]
    pub extern "C" fn nodes_release(nodes: u32, tree: u32) {
        let store = &mut state().store;
        match at(nodes) { Ok(nodes) => nodes.release(store, tree), Err(_) => store.release(tree) }
    }
    /// `root (32)` of each state that is kept.
    #[no_mangle]
    pub extern "C" fn nodes_keep(nodes: u32, size: usize) -> i32 {
        call(
            size,
            |args| {
                let mut roots = Vec::new();
                while !args.0.is_empty() {
                    roots.push(args.digest()?);
                }
                Ok(roots)
            },
            |_, roots, _| {
                at(nodes)?.keep(&roots);
                Ok(0)
            },
        )
    }
    /// `digest ‖ bytes`.
    #[no_mangle]
    pub extern "C" fn nodes_load(nodes: u32, size: usize) -> i32 {
        call(size, |args| Ok((args.digest()?, args.rest())), |store, (digest, bytes), _| at(nodes)?.load(store, &digest, bytes).map(|()| 0))
    }
    /// `digest`: 1 and `node (32) ‖ link (4)`, or 0 for none.
    #[no_mangle]
    pub extern "C" fn nodes_place(nodes: u32, size: usize) -> i32 {
        call(size, |args| args.digest(), |_, digest, out| {
            Ok(at(nodes)?.place_of(&digest).map_or(0, |(node, link)| {
                out.extend(node);
                out.extend(link.to_le_bytes());
                1
            }))
        })
    }
    /// `value`: its tree.
    #[no_mangle]
    pub extern "C" fn nodes_build(nodes: u32, size: usize) -> i32 {
        call(size, |args| Ok(args.rest()), |store, value, _| Ok(at(nodes)?.build(store, value)? as i32))
    }
    /// `edits`: the tree after them.
    #[no_mangle]
    pub extern "C" fn nodes_edit(nodes: u32, tree: u32, size: usize) -> i32 {
        call(size, |args| args.edits(), |store, all, _| Ok(at(nodes)?.edit(store, tree, &edits(&all))? as i32))
    }
    /// Keys and edits, for a tree from a witness that these nodes know the names in (`nodes_told`): the tree after them. It is given back with `release`.
    #[no_mangle]
    pub extern "C" fn nodes_edit_with(nodes: u32, tree: u32, size: usize) -> i32 {
        call(size, |args| args.keys_and_edits(), |store, (given, all), _| Ok(at(nodes)?.edit_with(store, tree, &edits(&all), keys(&given))? as i32))
    }
    /// `value`: the names in it, and the pieces of what is long.
    #[no_mangle]
    pub extern "C" fn nodes_told(nodes: u32, size: usize) -> i32 {
        call(size, |args| Ok(args.rest()), |_, value, _| at(nodes)?.told(value).map(|()| 0))
    }
    /// Whether the bytes are one value as the tree takes it, at `depth` steps from the root at least.
    #[no_mangle]
    pub extern "C" fn whole_value(depth: u32, size: usize) -> i32 {
        call(size, |args| Ok(args.rest()), |_, value, _| Ok(chronolog_tree::cbor::whole(value, 60usize.saturating_sub(depth as usize)).is_ok() as i32))
    }
    impl<'a> Args<'a> {
        /// `path ‖ most (4) ‖ [the key to go on after]`
        #[allow(clippy::type_complexity)]
        fn listed_from(&mut self) -> Result<(Vec<Vec<u8>>, usize, Option<&'a [u8]>)> {
            let (path, most) = (self.path()?, self.size()?);
            Ok((path, most, Some(self.rest()).filter(|after| !after.is_empty())))
        }
    }
    fn steps<'a>(keys: impl Iterator<Item = &'a [u8]>, out: &mut Vec<u8>) {
        for key in keys {
            out.extend((key.len() as u32).to_le_bytes());
            out.extend(key);
        }
    }
    /// `path ‖ most (4) ‖ after`: 0 no map, 1 and up to so many of its keys, each with its length (4) before it, or 2 and the digests of the parts to load first.
    #[no_mangle]
    pub extern "C" fn nodes_list(nodes: u32, tree: u32, size: usize) -> i32 {
        call(size, |args| args.listed_from(), |store, (path, most, after), out| Ok(match at(nodes)?.list(store, tree, &path, after, most)? {
            Listed::Nothing => 0,
            Listed::Keys(keys) => { steps(keys.iter().map(|key| &key[..]), out); 1 }
            Listed::Lacking(digests) => { out.extend(digests.iter().flatten()); 2 }
        }))
    }
    /// The same for the keys under which something else stands in `tree` than in `was`, whichever of the two has one there.
    #[no_mangle]
    pub extern "C" fn nodes_differ(nodes: u32, was: u32, tree: u32, size: usize) -> i32 {
        call(size, |args| args.listed_from(), |store, (path, most, after), out| {
            let (was, is) = (store.place(was, &path)?, store.place(tree, &path)?);
            Ok(match at(nodes)?.differ(store, was, is, after.map(chronolog_tree::layout::place).as_ref(), most.max(1))? {
                Differ::Changes { changes, .. } => { steps(changes.iter().map(|change| &change.step[..]), out); 1 }
                Differ::Lacking(digests) => { out.extend(digests.iter().flatten()); 2 }
            })
        })
    }
    /// `path`: 0 nothing, 1 and the value in CBOR, or 2 and the digests of the parts to load first.
    #[no_mangle]
    pub extern "C" fn nodes_whole(nodes: u32, tree: u32, size: usize) -> i32 {
        call(size, |args| args.path(), |store, path, out| Ok(whole(at(nodes)?.whole(store, tree, &path)?, out)))
    }
    /// The keys of the map at `path`, as a list: the answers of `nodes_whole`.
    #[no_mangle]
    pub extern "C" fn nodes_keys(nodes: u32, tree: u32, size: usize) -> i32 {
        call(size, |args| args.path(), |store, path, out| Ok(whole(at(nodes)?.keys_in(store, tree, &path)?, out)))
    }
    fn whole(answer: Whole, out: &mut Vec<u8>) -> i32 {
        match answer {
            Whole::Nothing => 0,
            Whole::Value(value) => { *out = value; 1 }
            Whole::Lacking(digests) => { out.extend(digests.iter().flatten()); 2 }
        }
    }
    /// `path`. Gives 0 nothing or 1 with the digest of what stands there, whether or not that is loaded.
    #[no_mangle]
    pub extern "C" fn nodes_digest(tree: u32, size: usize) -> i32 {
        call(size, |args| args.path(), |store, path, out| {
            let digest = store.digest_at(tree, &path)?;
            out.extend(digest.iter().flatten());
            Ok(digest.is_some() as i32)
        })
    }
    /// `steps (4) ‖ path`: 1 and the witness for what stands at `path`, made as if the place that many steps down were a state of its own, or 0 if nothing
    /// stands at that place. With `neighbours` also a witness that shows some in a private state.
    #[no_mangle]
    pub extern "C" fn nodes_proof(tree: u32, neighbours: u32, size: usize) -> i32 {
        call(size, |args| Ok((args.size()?, args.path()?)), |store, (start, path), out| {
            let witness = store.proof_at(tree, start, &path, neighbours != 0)?;
            Ok(witness.map_or(0, |witness| { *out = witness; 1 }))
        })
    }
    /// The new nodes: for each `digest (32) ‖ level (1) ‖ near (2) ‖ links (4) ‖ size (4)`, then the links, then its bytes. A link is the digest (32)
    /// of what it names, and where that is found: `0 ‖ number (4)`, `1 ‖ node (32) ‖ link (4)` or `2`.
    #[no_mangle]
    pub extern "C" fn nodes_write(nodes: u32, tree: u32) -> i32 {
        put_nodes(nodes, |nodes, store| nodes.write(store, tree))
    }
    /// Those that `before` doesn't have at the same place, or all if that is the greatest number.
    #[no_mangle]
    pub extern "C" fn nodes_write_after(nodes: u32, tree: u32, before: u32) -> i32 {
        put_nodes(nodes, |nodes, store| nodes.write_after(store, tree, Some(before).filter(|before| *before != u32::MAX)))
    }
    fn put_nodes(nodes: u32, make: impl FnOnce(&mut Nodes, &Store) -> Result<Vec<Node>>) -> i32 {
        call(0, |_| Ok(()), |store, (), out| {
            let nodes = at(nodes)?;
            let made = make(nodes, store)?;
            for node in &made {
                out.extend(node.digest);
                out.push(node.level);
                out.extend(node.near.to_le_bytes());
                out.extend((node.links.len() as u32).to_le_bytes());
                out.extend((node.bytes.len() as u32).to_le_bytes());
                for (link, name) in node.links.iter().zip(nodes.links_of(&node.digest)) {
                    out.extend(name);
                    match link {
                        Link::New(n) => { out.push(0); out.extend(n.to_le_bytes()) }
                        Link::From { node, at } => { out.push(1); out.extend(node); out.extend(at.to_le_bytes()) }
                        Link::Root(_) => out.push(2),
                    }
                }
                out.extend(&node.bytes);
            }
            Ok(made.len() as i32)
        })
    }
}
