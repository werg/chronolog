use super::*;
use alloc::collections::BTreeSet;
use alloc::vec;
extern crate std;
use std::collections::HashMap;

/// Numbers by chance, the same each time.
struct Random(u64);
impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn head(major: u8, n: usize) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=255 => vec![m | 24, n as u8],
        256..=65535 => [&[m | 25][..], &(n as u16).to_be_bytes()].concat(),
        _ => [&[m | 26][..], &(n as u32).to_be_bytes()].concat(),
    }
}
fn bytes(b: &[u8]) -> Vec<u8> {
    [&head(2, b.len())[..], b].concat()
}
fn key(n: usize) -> Vec<u8> {
    let mut k = vec![2];
    k.extend(blake3::hash(&n.to_le_bytes()).as_bytes());
    k
}

/// Somebody who keeps nodes by content hash, and hands them out by the ways a module names them.
#[derive(Default)]
struct Shelf {
    nodes: HashMap<[u8; 32], (Vec<u8>, Vec<[u8; 32]>)>,
}
/// What the shelf knows of one instance: which node each digest was.
#[derive(Default)]
struct Known(HashMap<Digest, [u8; 32]>);

impl Shelf {
    fn put(&mut self, known: &mut Known, new: &[Node]) -> Option<[u8; 32]> {
        let mut ids = Vec::new();
        for node in new {
            let links: Vec<[u8; 32]> = node.links.iter().map(|link| match link {
                Link::New(n) => ids[*n as usize],
                Link::From { node, at } => self.nodes[&known.0[node]].1[*at as usize],
                Link::Root(root) => known.0[root],
            }).collect();
            let id = *blake3::hash(&[&node.bytes[..], &links.concat()].concat()).as_bytes();
            known.0.insert(node.digest, id);
            self.nodes.insert(id, (node.bytes.clone(), links));
            ids.push(id);
        }
        ids.last().copied()
    }
    /// All nodes below one.
    fn below(&self, top: [u8; 32]) -> BTreeSet<[u8; 32]> {
        let (mut all, mut open) = (BTreeSet::new(), vec![top]);
        while let Some(id) = open.pop() {
            if all.insert(id) {
                open.extend(&self.nodes[&id].1);
            }
        }
        all
    }
}

/// One running copy of the module: a store, its nodes and what the shelf has given it.
struct Instance {
    store: Store,
    nodes: Nodes,
    known: Known,
    loaded: usize,
}
impl Instance {
    fn new(keys: &[(u32, Key)], cut: usize) -> Self {
        let nodes = if keys.is_empty() { Nodes::public() } else { Nodes::private(keys, keys[keys.len() - 1].0).unwrap() };
        Self { store: Store::new(), nodes: nodes.with_cut(cut), known: Known::default(), loaded: 0 }
    }
    fn open(&mut self, shelf: &Shelf, root: &Digest, top: [u8; 32]) -> Id {
        assert!(shelf.nodes.contains_key(&top));
        self.known.0.insert(*root, top);
        self.nodes.open(&mut self.store, root).unwrap()
    }
    /// Does it, and gets what is missing until it is done.
    fn with<T>(&mut self, shelf: &Shelf, mut run: impl FnMut(&mut Store, &mut Nodes) -> Result<T>) -> Result<T> {
        loop {
            match run(&mut self.store, &mut self.nodes) {
                Err(Error::Missing(digest)) => {
                    if let Some((node, at)) = self.nodes.place_of(&digest) {
                        self.known.0.insert(digest, shelf.nodes[&self.known.0[&node]].1[at as usize]);
                    }
                    self.nodes.load(&mut self.store, &digest, &shelf.nodes[&self.known.0[&digest]].0).unwrap();
                    self.loaded += 1;
                }
                done => return done,
            }
        }
    }
}

/// A state as plain data: three maps, one of them hardly used, and a list of records and values.
#[derive(Clone, Default)]
struct Model {
    maps: [BTreeMap<Vec<u8>, Vec<u8>>; 3],
    list: Vec<Item>,
}
#[derive(Clone, PartialEq, Debug)]
enum Item {
    Value(Vec<u8>),
    Record([u8; 64]),
}
const NAMES: [&str; 3] = ["accounts", "objects", "units"];

impl Model {
    fn empty() -> Vec<u8> {
        let mut v = head(5, 4);
        // Shorter keys first
        v.extend([&[0x64][..], b"list", &[0x80]].concat());
        for name in ["units", "objects", "accounts"] {
            v.extend([&head(3, name.len())[..], name.as_bytes(), &[0xa0]].concat());
        }
        v
    }
    /// Some changes at once, and what they do here.
    fn change(&mut self, random: &mut Random, size: usize) -> Vec<(Vec<Vec<u8>>, Option<Item>)> {
        let mut edits: BTreeMap<Vec<Vec<u8>>, Option<Item>> = BTreeMap::new();
        for _ in 0..size {
            let map = random.below(20).min(2);
            let k = key(random.below(if map == 2 { 5 } else { 400 }));
            let path = vec![layout::text(NAMES[map]), k.clone()];
            if random.below(3) == 0 {
                if self.maps[map].remove(&k).is_some() || edits.contains_key(&path) {
                    edits.insert(path, None);
                }
                continue;
            }
            // Mostly small, some larger than a node, some cut in pieces
            let length = match random.below(40) { 0 => 4000 + random.below(97), 1 => 4097 + random.below(20_000), 2 => 1500, _ => random.below(200) };
            let row = vec![random.next() as u8; length];
            self.maps[map].insert(k, bytes(&row));
            edits.insert(path, Some(Item::Value(bytes(&row))));
        }
        let before = self.list.len();
        match random.below(4) {
            0 => for _ in 0..random.below(before + 1) {
                self.list.pop();
                edits.insert(vec![layout::text("list"), layout::number(self.list.len() as i64)], None);
            },
            _ => for _ in 0..random.below(size + 1) {
                let at = if random.below(2) == 0 && before > 0 { random.below(before) } else { self.list.len() };
                let item = if random.below(3) == 0 { Item::Value(bytes(&vec![1; random.below(300)])) } else { Item::Record([random.next() as u8; 64]) };
                if at < self.list.len() { self.list[at] = item.clone() } else { self.list.push(item.clone()) }
                edits.insert(vec![layout::text("list"), layout::number(at as i64)], Some(item));
            },
        }
        // What went and was never there is no edit; what came and went in one batch neither
        edits.into_iter().collect()
    }
    fn check(&self, shelf: &Shelf, instance: &mut Instance, tree: Id, random: &mut Random, looks: usize) {
        for _ in 0..looks {
            let map = random.below(3);
            let k = key(random.below(if map == 2 { 5 } else { 400 }));
            let path = vec![layout::text(NAMES[map]), k.clone()];
            let found = instance.with(shelf, |store, nodes| {
                Ok(match store.get(tree, &path)? {
                    crate::Answer::Nothing => None,
                    crate::Answer::Value(_, value) => Some(value.to_vec()),
                    crate::Answer::Container(_, Kind::Bytes, _) => Some(bytes(&nodes.long(store, tree, &path)?)),
                    other => panic!("{other:?}"),
                })
            });
            assert_eq!(found.unwrap().as_ref(), self.maps[map].get(&k));
            let at = random.below(self.list.len() + 2);
            let path = vec![layout::text("list"), layout::number(at as i64)];
            let found = instance.with(shelf, |store, _| {
                Ok(match store.get(tree, &path)? {
                    crate::Answer::Nothing => None,
                    crate::Answer::Value(_, value) => Some(Item::Value(value.to_vec())),
                    crate::Answer::Record(_, record) => Some(Item::Record(*record)),
                    other => panic!("{other:?}"),
                })
            });
            assert_eq!(found.unwrap().as_ref(), self.list.get(at));
        }
    }
}
fn edits(changes: &[(Vec<Vec<u8>>, Option<Item>)]) -> Vec<Edit<'_>> {
    changes.iter().map(|(path, item)| Edit { path, what: match item {
        None => What::Gone,
        Some(Item::Value(value)) => What::Value(value),
        Some(Item::Record(record)) => What::Record(record),
    } }).collect()
}
fn all_keys(n: u32) -> Vec<(u32, Key)> {
    (1..=n).map(|n| (n * 256, Key::root(&[n as u8; 32]))).collect()
}

/// Loads all there is.
fn load_all(shelf: &Shelf, instance: &mut Instance) {
    loop {
        let open: Vec<Digest> = instance.nodes.closed.iter().filter(|(_, spots)| !spots.is_empty()).map(|(digest, _)| *digest).collect();
        let pieces: Vec<Digest> = instance.nodes.long.values().flatten().filter(|p| !instance.nodes.pieces.contains_key(*p)).copied().collect();
        if open.is_empty() && pieces.is_empty() {
            return;
        }
        for digest in open.into_iter().chain(pieces) {
            let mut asked = false;
            instance.with(shelf, |_, _| if core::mem::replace(&mut asked, true) { Ok(()) } else { Err(Error::Missing(digest)) }).unwrap();
        }
    }
}

/// Batches by chance on a warm copy and on a cold one, against the tree without nodes and against plain data.
fn history(seed: u64, private: bool, cuts: &[usize], batches: usize, size: usize) {
    let mut random = Random(seed);
    let (mut shelf, mut model) = (Shelf::default(), Model::default());
    let mut keys = if private { all_keys(1) } else { vec![] };
    let mut plain = Store::new();
    let mut whole = plain.build(&Model::empty(), keys.first().map(|(_, k)| k)).unwrap();
    let mut warm = Instance::new(&keys, cuts[0]);
    let mut tree = warm.nodes.build(&mut warm.store, &Model::empty()).unwrap();
    let first = warm.nodes.write(&warm.store, tree).unwrap();
    let mut top = shelf.put(&mut warm.known, &first).unwrap();
    for batch in 0..batches {
        let cut = cuts[random.below(cuts.len())];
        if private && random.below(6) == 0 {
            keys = all_keys(keys.len() as u32 + 1);
        }
        let root = warm.store.digest(tree);
        // An instance works with one set of keys, and may go at any time
        if private && warm.nodes.keys.as_ref().unwrap().0.len() != keys.len() || random.below(5) == 0 || cuts.len() > 1 {
            warm = Instance::new(&keys, cut);
            tree = warm.open(&shelf, &root, top);
        }
        // Something is tried and thrown away, now and then the very same as what comes next
        let mut other = model.clone();
        let mut same = Random(random.0);
        let tried = other.change(if batch % 3 == 0 { &mut same } else { &mut random }, 1 + (batch * 7) % size);
        warm.nodes.begin(&warm.store, Some(tree)).unwrap();
        let away = warm.with(&shelf, |store, nodes| nodes.edit(store, tree, &edits(&tried))).unwrap();
        warm.with(&shelf, |store, nodes| nodes.write(store, away)).unwrap();
        warm.nodes.begin(&warm.store, Some(tree)).unwrap();
        let changes = model.change(&mut random, 1 + (batch * 7) % size);
        let edits = edits(&changes);
        let all = StateKeys::new(&keys.iter().map(|k| k.1).collect::<Vec<_>>()).ok();
        whole = plain.edit(whole, &edits, all.as_ref().map(Keys::State)).unwrap();
        let mut cold = Instance::new(&keys, cut);
        let from = cold.open(&shelf, &root, top);
        let mut tops = Vec::new();
        for (instance, tree) in [(&mut warm, &mut tree), (&mut cold, &mut { from })] {
            let before = *tree;
            *tree = instance.with(&shelf, |store, nodes| nodes.edit(store, before, &edits)).unwrap();
            let after = *tree;
            assert_eq!(instance.store.digest(after), plain.digest(whole), "batch {batch}");
            let new = instance.with(&shelf, |store, nodes| nodes.write(store, after)).unwrap();
            assert!(new.iter().all(|n| n.bytes.len() <= cut + 200 || n.bytes.len() <= 4096 + 100), "{:?}", new.iter().map(|n| n.bytes.len()).max());
            assert_eq!(new.is_empty(), edits.is_empty() || instance.store.digest(after) == root);
            tops.push(shelf.put(&mut instance.known, &new).unwrap_or(top));
            // It was handed over
            assert_eq!(instance.nodes.write(&instance.store, after).unwrap(), vec![]);
        }
        assert_eq!(tops[0], tops[1], "a warm copy and a cold one write the same nodes: batch {batch}");
        top = tops[0];
        assert!(!shelf.below(top).is_empty());
        model.check(&shelf, &mut warm, tree, &mut random, 5);
        if batch % 5 == 0 {
            // The cut comes from the content alone, whatever came and went before
            let mut again = Instance::new(&keys, cut);
            let all = again.open(&shelf, &plain.digest(whole), top);
            load_all(&shelf, &mut again);
            model.check(&shelf, &mut again, all, &mut random, 20);
            if cuts.len() == 1 {
                again.nodes.parts.clear();
                again.nodes.from.clear();
                again.nodes.states.clear();
                let nodes = again.nodes.write(&again.store, all).unwrap();
                let mut other = Shelf::default();
                let id = other.put(&mut Known::default(), &nodes).unwrap();
                assert_eq!(other.below(id), shelf.below(top), "batch {batch}");
            }
        }
    }
}

#[test]
fn a_state_in_nodes_is_the_state() {
    for seed in 1..=12 {
        history(seed * 7919, seed % 2 == 0, &[CUT], 40, 60);
    }
}

#[test]
fn small_nodes_make_many_levels() {
    for seed in 1..=12 {
        history(seed * 104_729, seed % 2 == 0, &[300], 30, 60);
    }
}

#[test]
fn any_cut_is_read() {
    for seed in 1..=12 {
        history(seed * 1299_709, seed % 2 == 0, &[200, 700, CUT], 30, 60);
    }
}

/// A state of some size: its nodes, its top one and its root.
fn some(shelf: &mut Shelf, keys: &[(u32, Key)], rows: usize) -> (Digest, [u8; 32], Model) {
    let (mut random, mut model, mut one) = (Random(5), Model::default(), Instance::new(keys, CUT));
    let empty = one.nodes.build(&mut one.store, &Model::empty()).unwrap();
    let changes = model.change(&mut random, rows);
    let tree = one.nodes.edit(&mut one.store, empty, &edits(&changes)).unwrap();
    let new = one.nodes.write(&one.store, tree).unwrap();
    (one.store.digest(tree), shelf.put(&mut one.known, &new).unwrap(), model)
}

#[test]
fn a_node_that_was_changed_is_refused_and_the_right_one_still_works() {
    for keys in [vec![], all_keys(2)] {
        let mut shelf = Shelf::default();
        let (root, top, model) = some(&mut shelf, &keys, 300);
        let mut random = Random(77);
        let mut one = Instance::new(&keys, CUT);
        let tree = one.open(&shelf, &root, top);
        let (mut refused, mut taken) = (0, 0);
        loop {
            let open = one.nodes.closed.iter().find(|(_, spots)| !spots.is_empty()).map(|(digest, _)| *digest);
            let piece = one.nodes.long.values().flatten().find(|p| !one.nodes.pieces.contains_key(*p)).copied();
            let Some(digest) = open.or(piece) else { break };
            if let Some((node, at)) = one.nodes.place_of(&digest) {
                one.known.0.insert(digest, shelf.nodes[&one.known.0[&node]].1[at as usize]);
            }
            let right = &shelf.nodes[&one.known.0[&digest]].0;
            for _ in 0..40 {
                let mut wrong = right.clone();
                match random.below(4) {
                    0 => { wrong.truncate(random.below(right.len())); }
                    1 => { let at = random.below(right.len() + 1); wrong.insert(at, random.below(12) as u8); }
                    2 => { let at = random.below(right.len()); wrong[at] = random.below(12) as u8; }
                    _ => { let at = random.below(right.len()); wrong[at] ^= 1 << random.below(8); }
                }
                if wrong == *right { continue }
                match one.nodes.load(&mut one.store, &digest, &wrong) {
                    Err(Error::Witness(_)) => refused += 1,
                    // Another number of a key, one that nobody has
                    Err(Error::Key(at)) => assert!(at == digest && !keys.is_empty()),
                    // Only what a link says of level and size is in no digest
                    Ok(()) => { taken += 1; break }
                    other => panic!("{other:?}"),
                }
            }
            one.nodes.load(&mut one.store, &digest, right).unwrap();
        }
        assert!(refused > 200 && taken < refused / 20, "{refused} refused, {taken} taken");
        model.check(&shelf, &mut one, tree, &mut random, 300);
    }
}

#[test]
fn a_key_that_is_not_there_is_no_verdict() {
    let mut shelf = Shelf::default();
    let (root, top, _) = some(&mut shelf, &all_keys(2), 50);
    let mut one = Instance::new(&all_keys(1), CUT);
    one.open(&shelf, &root, top);
    assert_eq!(one.nodes.load(&mut one.store, &root, &shelf.nodes[&top].0), Err(Error::Key(root)));
    // The number is there, and the key behind it is another
    let wrong = [(256, Key::root(&[1; 32])), (512, Key::root(&[9; 32]))];
    let mut one = Instance::new(&wrong, CUT);
    one.open(&shelf, &root, top);
    assert!(matches!(one.nodes.load(&mut one.store, &root, &shelf.nodes[&top].0), Err(Error::Witness(_))));
}

#[test]
fn a_look_loads_only_the_way() {
    let mut shelf = Shelf::default();
    let (root, top, model) = some(&mut shelf, &[], 2000);
    let all = shelf.below(top).len();
    let mut one = Instance::new(&[], CUT);
    let tree = one.open(&shelf, &root, top);
    let (k, row) = model.maps[0].iter().find(|(_, row)| row.len() < 200).unwrap();
    let path = [layout::text("accounts"), k.clone()];
    let found = one.with(&shelf, |store, _| Ok(matches!(store.get(tree, &path)?, crate::Answer::Value(_, value) if value == &row[..])));
    assert_eq!(found, Ok(true));
    assert!(one.loaded <= 4 && all > 20, "{} of {all}", one.loaded);
}

#[test]
fn names_are_found_without_what_stands_under_them() {
    let row = |n: usize, size: usize| bytes(&vec![n as u8; size]);
    // Short values, ones that would fill most of a node, a list and long ones, side by side; and an item of the list that is the same as one of them
    let value = |n: usize| match n % 4 {
        0 => row(n, 20),
        1 => row(n, 3000),
        2 => [head(4, 3), row(n - 1, 3000), row(n, 2000), row(n, 10)].concat(),
        _ => row(n, 9000),
    };
    let mut state = [&[0xa2][..], &head(3, 4), b"last", &[0xa0], &head(3, 5), b"topic", &head(5, 80)].concat();
    let mut names: Vec<Vec<u8>> = (10..90usize).map(|n| [&head(3, 3)[..], std::format!("t{n}").as_bytes()].concat()).collect();
    for (n, name) in names.iter().enumerate() {
        state.extend([&name[..], &value(n)].concat());
    }
    names.sort();
    let topic = [layout::text("topic")];
    for keys in [vec![], all_keys(2)] {
        let (mut shelf, mut warm) = (Shelf::default(), Instance::new(&keys, CUT));
        let tree = warm.nodes.build(&mut warm.store, &state).unwrap();
        let first = warm.nodes.write(&warm.store, tree).unwrap();
        let top = shelf.put(&mut warm.known, &first).unwrap();
        let mut cold = Instance::new(&keys, CUT);
        let theirs = cold.open(&shelf, &warm.store.digest(tree), top);
        loop {
            match cold.nodes.keys_in(&mut cold.store, theirs, &topic).unwrap() {
                Whole::Value(list) => {
                    let mut found: Vec<Vec<u8>> = list[2..].chunks(4).map(<[u8]>::to_vec).collect();
                    found.sort();
                    assert_eq!(found, names);
                    // And so are their digests
                    for n in 10..90usize {
                        let path = [layout::text("topic"), layout::text(&std::format!("t{n}"))];
                        assert_eq!(cold.store.digest_at(theirs, &path).unwrap(), warm.store.digest_at(tree, &path).unwrap());
                    }
                    break;
                }
                Whole::Lacking(digests) => for digest in digests {
                    if let Some((node, at)) = cold.nodes.place_of(&digest) {
                        cold.known.0.insert(digest, shelf.nodes[&cold.known.0[&node]].1[at as usize]);
                    }
                    cold.nodes.load(&mut cold.store, &digest, &shelf.nodes[&cold.known.0[&digest]].0).unwrap();
                    cold.loaded += 1;
                },
                Whole::Nothing => panic!("it is there"),
            }
        }
        assert!(cold.loaded <= 6 && first.len() > 60, "{} of {}", cold.loaded, first.len());
        assert!(whole(&shelf, &mut cold, theirs, &[]).0 == Some(state.clone()));
        // A value that changes takes its own node and the way there with it, and a device that began with the root writes the same
        let (path, to) = ([layout::text("topic"), layout::text("t11")], row(1, 2500));
        let edit = [Edit { path: &path, what: What::Value(&to) }];
        let next = warm.nodes.edit(&mut warm.store, tree, &edit).unwrap();
        let new = warm.nodes.write(&warm.store, next).unwrap();
        assert!(new.len() <= 5, "{}", new.len());
        let bytes = |nodes: &[Node]| nodes.iter().map(|node| node.bytes.clone()).collect::<Vec<_>>();
        let mut other = Instance::new(&keys, CUT);
        let same = other.open(&shelf, &warm.store.digest(tree), top);
        let after = other.with(&shelf, |store, nodes| nodes.edit(store, same, &edit)).unwrap();
        assert_eq!(bytes(&other.with(&shelf, |store, nodes| nodes.write(store, after)).unwrap()), bytes(&new));
        // Once it holds nothing but that state, all others come anew
        warm.nodes.begin(&warm.store, None).unwrap();
        assert_eq!(warm.nodes.write(&warm.store, tree).unwrap().len(), first.len());
    }
}

/// All that differs, in parts, with everything loaded that it asks for. Rows are in the CBOR they were written in.
fn differences(shelf: &Shelf, one: &mut Instance, was: Option<Id>, is: Id, name: &str, most: usize) -> BTreeMap<Vec<u8>, Option<Vec<u8>>> {
    let (path, mut out, mut after) = ([layout::text(name)], BTreeMap::new(), None);
    let is = one.with(shelf, |store, _| store.at(is, &path)).unwrap();
    let was = was.map(|was| one.with(shelf, |store, _| store.at(was, &path)).unwrap());
    let mut last = None;
    loop {
        match one.nodes.differ(&one.store, was, Some(is), after.as_ref(), most) {
            Ok(Differ::Lacking(all)) => for digest in all {
                let mut asked = false;
                one.with(shelf, |_, _| if core::mem::replace(&mut asked, true) { Ok(()) } else { Err(Error::Missing(digest)) }).unwrap();
            },
            Ok(Differ::Changes { changes, more }) => {
                assert!(changes.len() <= most + 1);
                for change in changes {
                    assert!(last < Some(change.at), "each once, in order");
                    last = Some(change.at);
                    let row = change.is.map(|place| match one.store.answer(place).unwrap() {
                        crate::Answer::Value(_, value) => value.to_vec(),
                        _ => bytes(&one.nodes.long_of(&one.store, place).unwrap()),
                    });
                    assert!(out.insert(change.step, row).is_none());
                }
                after = more;
                if after.is_none() {
                    return out;
                }
            }
            Err(error) => panic!("{error:?}"),
        }
    }
}

#[test]
fn what_differs_is_what_differs() {
    for seed in 1..=8 {
        let (mut random, mut shelf, mut model) = (Random(seed * 611_953), Shelf::default(), Model::default());
        let private = seed % 2 == 0;
        let mut keys = if private { all_keys(1) } else { vec![] };
        let mut one = Instance::new(&keys, 700);
        let mut tree = one.nodes.build(&mut one.store, &Model::empty()).unwrap();
        let first = one.nodes.write(&one.store, tree).unwrap();
        let mut states = vec![(one.store.digest(tree), shelf.put(&mut one.known, &first).unwrap(), model.clone())];
        for batch in 0..8 {
            if private && batch == 4 {
                keys = all_keys(2);
                one = Instance::new(&keys, 700);
                tree = one.open(&shelf, &states[batch].0, states[batch].1);
            }
            let changes = model.change(&mut random, 1 + batch * 20);
            let edits = edits(&changes);
            tree = one.with(&shelf, |store, nodes| nodes.edit(store, tree, &edits)).unwrap();
            let new = one.with(&shelf, |store, nodes| nodes.write(store, tree)).unwrap();
            let top = shelf.put(&mut one.known, &new).unwrap_or(states[batch].1);
            states.push((one.store.digest(tree), top, model.clone()));
        }
        for _ in 0..12 {
            let (a, b) = (random.below(states.len() + 1), random.below(states.len()));
            let mut cold = Instance::new(&keys, 700);
            let was = states.get(a).map(|s| cold.open(&shelf, &s.0, s.1));
            let is = cold.open(&shelf, &states[b].0, states[b].1);
            for (map, name) in NAMES.iter().enumerate() {
                let (none, now) = (BTreeMap::new(), &states[b].2.maps[map]);
                let before = states.get(a).map_or(&none, |s| &s.2.maps[map]);
                let mut expected: BTreeMap<Vec<u8>, Option<Vec<u8>>> = now.iter().filter(|(k, v)| before.get(*k) != Some(*v)).map(|(k, v)| (k.clone(), Some(v.clone()))).collect();
                expected.extend(before.keys().filter(|k| !now.contains_key(*k)).map(|k| (k.clone(), None)));
                assert!(differences(&shelf, &mut cold, was, is, name, 1 + random.below(60)) == expected, "seed {seed}, {name}, {a} to {b}");
            }
        }
    }
}

/// Each topic is kept by itself, and all of them are read from the one root above.
#[test]
fn a_state_with_nodes_of_its_own_is_read_from_the_one_it_stands_in() {
    for (keys, cut) in [(vec![], CUT), (all_keys(2), CUT), (vec![], 300), (all_keys(2), 300)] {
        let private = !keys.is_empty();
        let mut shelf = Shelf::default();
        let mut above = Instance::new(&keys, cut);
        // { t: {}, x: 1 }
        let mut tree = above.nodes.build(&mut above.store, &[0xa2, 0x61, b't', 0xa0, 0x61, b'x', 1]).unwrap();
        let state = StateKeys::new(&keys.iter().map(|k| k.1).collect::<Vec<_>>()).ok();
        let mut random = Random(9);
        let names: Vec<Vec<Vec<u8>>> = (0..40).map(|n| vec![layout::text("t"), key(n)]).collect();
        let mut topics: Vec<(Model, Instance, Id)> = names.iter().map(|name| {
            let own: Vec<(u32, Key)> = match &state {
                Some(state) => keys.iter().map(|k| k.0).zip(above.store.keys_at(tree, name, state).unwrap().iter().copied()).collect(),
                None => vec![],
            };
            let mut topic = Instance::new(&own, cut);
            let empty = topic.nodes.build(&mut topic.store, &Model::empty()).unwrap();
            (Model::default(), topic, empty)
        }).collect();
        let mut top = [0; 32];
        for batch in 0..12 {
            // Some topics change, and each one's new nodes come from it alone
            let changed: Vec<usize> = (0..names.len()).filter(|_| batch == 0 || random.below(8) == 0).collect();
            let mut roots = Vec::new();
            for &n in &changed {
                let (model, topic, tree) = &mut topics[n];
                let size = if n == 0 { 200 } else { 4 };
                let changes = model.change(&mut random, size);
                let before = *tree;
                *tree = topic.with(&shelf, |store, nodes| nodes.edit(store, before, &edits(&changes))).unwrap();
                let after = *tree;
                let new = topic.with(&shelf, |store, nodes| nodes.write(store, after)).unwrap();
                let root = topic.store.digest(after);
                if let Some(top) = shelf.put(&mut topic.known, &new) {
                    above.known.0.insert(root, top);
                }
                roots.push(root);
            }
            let known: Vec<Edit> = changed.iter().zip(&roots).map(|(n, root)| Edit { path: &names[*n], what: What::Known { root, private } }).collect();
            let before = tree;
            tree = above.with(&shelf, |store, nodes| nodes.edit(store, before, &known)).unwrap();
            let after = tree;
            let new = above.with(&shelf, |store, nodes| nodes.write(store, after)).unwrap();
            // Nothing of a topic is written again above it, also of one that was read there
            let size: usize = new.iter().map(|node| node.bytes.len()).sum();
            assert!(size <= 150 * names.len(), "{size} bytes in {} nodes", new.len());
            top = shelf.put(&mut above.known, &new).unwrap_or(top);
            // Whoever comes new has only the one root
            let mut reader = Instance::new(&keys, cut);
            let root = above.store.digest(tree);
            let whole = reader.open(&shelf, &root, top);
            for (instance, whole) in [(&mut reader, whole), (&mut above, tree)] {
                for n in [0, random.below(names.len())] {
                    let inside = [&names[n][..], &[layout::text(NAMES[0])]].concat();
                    for (step, row) in topics[n].0.maps[0].iter().take(5) {
                        let path = [&inside[..], &[step.clone()]].concat();
                        let there = instance.with(&shelf, |store, nodes| match store.get(whole, &path)? {
                            crate::Answer::Value(_, value) => Ok(value.to_vec()),
                            _ => Ok(bytes(&nodes.long(store, whole, &path)?)),
                        });
                        assert_eq!(there.as_ref(), Ok(row));
                    }
                }
            }
            // What differs is found above, and then in each topic
            let mut follower = Instance::new(&keys, cut);
            let is = follower.open(&shelf, &root, top);
            let t = [layout::text("t")];
            let found = follower.with(&shelf, |store, nodes| {
                let is = store.at(is, &t)?;
                match nodes.differ(store, None, Some(is), None, 1000)? {
                    Differ::Lacking(parts) => Err(Error::Missing(parts[0])),
                    Differ::Changes { changes, .. } => Ok(changes),
                }
            }).unwrap();
            assert_eq!(found.len(), names.len());
            let place = found[0].is.unwrap();
            let maps = follower.with(&shelf, |store, nodes| match nodes.differ(store, None, Some(place), None, 1000)? {
                Differ::Lacking(parts) => Err(Error::Missing(parts[0])),
                Differ::Changes { changes, .. } => Ok(changes.len()),
            });
            assert_eq!(maps, Ok(4));
        }
    }
}

/// Parts that lie side by side in the tree have names side by side, and everybody gives a node the same.
#[test]
fn a_node_tells_its_level_and_where_it_begins() {
    let mut shelf = Shelf::default();
    let mut random = Random(3);
    let mut one = Instance::new(&[], CUT);
    // A map of rows by chance, some of them maps, as one state of 3,000 entries
    let empty = one.nodes.build(&mut one.store, &[0xa0]).unwrap();
    let rows: Vec<(Vec<Vec<u8>>, Vec<u8>)> = (0..3000).map(|n| {
        let long = random.below(200) == 0;
        (vec![key(n)], bytes(&vec![n as u8; if long { 9000 } else { 60 }]))
    }).collect();
    let set: Vec<Edit> = rows.iter().map(|(path, row)| Edit { path, what: What::Value(row) }).collect();
    let tree = one.nodes.edit(&mut one.store, empty, &set).unwrap();
    let new = one.nodes.write(&one.store, tree).unwrap();
    shelf.put(&mut one.known, &new);
    assert!(new.iter().any(|node| node.level > 0));
    let lowest: Vec<u16> = new.iter().filter(|node| node.level == 0 && node.bytes[0] == MAP_PART).map(|node| node.near).collect();
    // They are made in the order of the tree, the right one of two first
    let all: BTreeSet<u16> = lowest.iter().copied().collect();
    assert!(lowest.len() > 40 && all.len() == lowest.len(), "{} of {}", all.len(), lowest.len());
    for node in &new {
        // Each begins where the first of what it names begins, or before
        let below = node.links.iter().filter_map(|link| if let Link::New(n) = link { Some(new[*n as usize].near) } else { None }).min();
        assert!(below.is_none_or(|below| node.near <= below), "{} {below:?}", node.near);
    }
    // One row anew: what is made again keeps its name
    let path = [key(7)];
    let next = one.nodes.edit(&mut one.store, tree, &[Edit { path: &path, what: What::Value(&[1]) }]).unwrap();
    for node in one.nodes.write(&one.store, next).unwrap() {
        assert!(new.iter().any(|old| (old.level, old.near, old.bytes[0]) == (node.level, node.near, node.bytes[0])));
    }
}

/// Reads a whole place, and loads what it lacks until it is all there.
fn whole(shelf: &Shelf, instance: &mut Instance, tree: Id, path: &[Vec<u8>]) -> (Option<Vec<u8>>, usize) {
    for rounds in 0.. {
        match instance.nodes.whole(&mut instance.store, tree, path).unwrap() {
            Whole::Nothing => return (None, rounds),
            Whole::Value(value) => return (Some(value), rounds),
            Whole::Lacking(digests) => for digest in digests {
                // Two alike parts of a public state are one node
                if let Some((node, at)) = instance.nodes.place_of(&digest) {
                    let id = shelf.nodes[&instance.known.0[&node]].1[at as usize];
                    instance.known.0.insert(digest, id);
                }
                instance.nodes.load(&mut instance.store, &digest, &shelf.nodes[&instance.known.0[&digest]].0).unwrap();
            },
        }
    }
    unreachable!()
}

#[test]
fn a_place_is_read_back_as_the_value_that_was_set() {
    let text = |s: &str| [&head(3, s.len())[..], s.as_bytes()].concat();
    let long = "line of a long text\n".repeat(900);
    // Keys in canonical order: shorter ones first, then by their bytes. Each kind of key and value once
    let small = [&[0xa7][..], &[0x05, 0xf6], &[0x24, 0xf5], &[0x18, 200, 0x19, 1, 0], &bytes(&[7]), &bytes(&[1; 9]), &text("a"), &[0x80], &text("b"), &[0xa0], &text("ab"), &[0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0]].concat();
    let mut rows = head(4, 700);
    for n in 0..700usize {
        rows.extend([&[0xa2][..], &text("n"), &head(0, n), &text("name"), &text(&std::format!("row number {n}"))].concat());
    }
    let value = [&[0xa3][..], &text("rows"), &rows, &text("text"), &text(&long), &text("small"), &small].concat();
    for keys in [vec![], all_keys(2)] {
        let (mut shelf, mut warm) = (Shelf::default(), Instance::new(&keys, CUT));
        let tree = warm.nodes.build(&mut warm.store, &value).unwrap();
        let nodes = warm.nodes.write(&warm.store, tree).unwrap();
        let top = shelf.put(&mut warm.known, &nodes).unwrap();
        assert_eq!(whole(&shelf, &mut warm, tree, &[]), (Some(value.clone()), 0));
        let mut cold = Instance::new(&keys, CUT);
        let tree = cold.open(&shelf, &warm.store.digest(tree), top);
        let (read, _) = whole(&shelf, &mut cold, tree, &[layout::text("small")]);
        assert_eq!(read, Some(small.clone()));
        assert_eq!(whole(&shelf, &mut cold, tree, &[layout::text("none")]).0, None);
        let (read, rounds) = whole(&shelf, &mut cold, tree, &[]);
        assert!(read == Some(value.clone()));
        assert!(rounds <= 4, "a round loads all that is lacking side by side, not one after the other: {rounds}");
    }
}

#[test]
fn a_tree_that_was_given_back_leaves_the_others_as_they_are() {
    let (mut shelf, mut warm) = (Shelf::default(), Instance::new(&[], 256));
    let mut model = Model::default();
    let mut random = Random(77);
    let mut tree = warm.nodes.build(&mut warm.store, &Model::empty()).unwrap();
    let nodes = warm.nodes.write(&warm.store, tree).unwrap();
    let mut top = shelf.put(&mut warm.known, &nodes).unwrap();
    for _ in 0..6 {
        let changes = model.change(&mut random, 40);
        tree = warm.nodes.edit(&mut warm.store, tree, &edits(&changes)).unwrap();
        let nodes = warm.nodes.write(&warm.store, tree).unwrap();
        top = shelf.put(&mut warm.known, &nodes).unwrap_or(top);
    }
    // Opened from its root, so most of it is closed, and then changed again and again
    let mut cold = Instance::new(&[], 256);
    let mut now = cold.open(&shelf, &warm.store.digest(tree), top);
    let mut most = 0;
    for step in 0..60 {
        let changes = model.change(&mut random, 3);
        let edits = edits(&changes);
        let next = cold.with(&shelf, |store, nodes| nodes.edit(store, now, &edits)).unwrap();
        tree = warm.nodes.edit(&mut warm.store, tree, &edits).unwrap();
        assert_eq!(cold.store.digest(next), warm.store.digest(tree));
        cold.with(&shelf, |store, nodes| nodes.write(store, next)).map(|new| shelf.put(&mut cold.known, &new)).unwrap();
        cold.nodes.release(&mut cold.store, now);
        now = next;
        assert!(cold.nodes.closed.values().flatten().all(|(id, _)| matches!(cold.store.body(*id), Body::Stub { .. })));
        model.check(&shelf, &mut cold, now, &mut random, 3);
        if step == 30 {
            most = cold.store.nodes();
        }
    }
    assert!(cold.store.nodes() < 2 * most, "old trees stay in memory: {} after {most}", cold.store.nodes());
    cold.nodes.release(&mut cold.store, now);
    assert_eq!((cold.store.nodes(), cold.nodes.closed.len()), (0, 0));
}

#[test]
fn a_very_long_text_has_its_pieces_in_rows() {
    let row = crate::layout::ROW * crate::layout::PIECE;
    for size in [row, row + 1, 2 * row, 2 * row + 5000, 3_000_000] {
        let long: Vec<u8> = (0..size).map(|n| (n / 4096 * 7 + n % 251) as u8).collect();
        let value = [&[0xa2][..], &[0x61, b'a'], &bytes(&long), &[0x61, b'b', 1]].concat();
        for keys in [vec![], all_keys(1)] {
            let (mut shelf, mut warm) = (Shelf::default(), Instance::new(&keys, CUT));
            let tree = warm.nodes.build(&mut warm.store, &value).unwrap();
            let nodes = warm.nodes.write(&warm.store, tree).unwrap();
            assert!(nodes.iter().all(|node| node.bytes.len() < 4400));
            let top = shelf.put(&mut warm.known, &nodes).unwrap();
            let mut cold = Instance::new(&keys, CUT);
            let tree = cold.open(&shelf, &warm.store.digest(tree), top);
            let (read, rounds) = whole(&shelf, &mut cold, tree, &[]);
            assert!(read == Some(value.clone()) && rounds <= 4, "{size}: {rounds}");
            // What stands beside it changes, and none of the text is written again
            let next = cold.nodes.edit(&mut cold.store, tree, &[Edit { path: &[crate::layout::text("b")], what: What::Value(&[2]) }]).unwrap();
            assert!(cold.nodes.write(&cold.store, next).unwrap().len() <= 2);
        }
    }
}
