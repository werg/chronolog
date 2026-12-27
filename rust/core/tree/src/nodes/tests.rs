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

/// A node's bytes, and the content hashes of the nodes that it names.
type Kept = (Vec<u8>, Vec<[u8; 32]>);
/// Somebody who keeps nodes by content hash, and hands them out by the ways a module names them.
#[derive(Default)]
struct Shelf {
    nodes: HashMap<[u8; 32], Kept>,
    digests: HashMap<[u8; 32], Digest>,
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
            self.digests.insert(id, node.digest);
            ids.push(id);
        }
        ids.last().copied()
    }
    /// Throws away all but the state under `top`, for one instance that is told so.
    fn sweep(&mut self, instance: &mut Instance, root: &Digest, top: [u8; 32]) {
        instance.nodes.keep(std::slice::from_ref(root));
        let below = self.below(top);
        self.nodes.retain(|id, _| below.contains(id));
        instance.known.0.retain(|_, id| below.contains(id));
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
        Self { store: Store::new(), nodes: nodes.with_cut(cut).with_states(), known: Known::default(), loaded: 0 }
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
/// With `sweeps` whoever keeps the nodes throws away what the state doesn't need; without, a program is told to begin with it.
fn history(seed: u64, private: bool, cut: usize, batches: usize, size: usize, sweeps: bool) {
    let mut random = Random(seed);
    let (mut shelf, mut model) = (Shelf::default(), Model::default());
    let mut keys = if private { all_keys(1) } else { vec![] };
    let mut plain = Store::new();
    let mut whole = plain.build(&Model::empty(), keys.first().map(|(_, k)| k)).unwrap();
    let mut warm = Instance::new(&keys, cut);
    let mut tree = warm.nodes.build(&mut warm.store, &Model::empty()).unwrap();
    let first = warm.nodes.write(&warm.store, tree).unwrap();
    let mut top = shelf.put(&mut warm.known, &first).unwrap();
    for batch in 0..batches {
        if private && random.below(6) == 0 {
            keys = all_keys(keys.len() as u32 + 1);
        }
        let root = warm.store.digest(tree);
        // An instance works with one set of keys, and may go at any time
        if private && warm.nodes.keys.as_ref().unwrap().0.len() != keys.len() || random.below(5) == 0 {
            warm = Instance::new(&keys, cut);
            tree = warm.open(&shelf, &root, top);
        }
        // Something is tried and thrown away, now and then the very same as what comes next
        let mut other = model.clone();
        let mut same = Random(random.0);
        let tried = other.change(if batch % 3 == 0 { &mut same } else { &mut random }, 1 + (batch * 7) % size);
        let to = |shelf: &mut Shelf, warm: &mut Instance| if sweeps { shelf.sweep(warm, &root, top) } else { warm.nodes.begin(&warm.store, Some(tree)).unwrap() };
        to(&mut shelf, &mut warm);
        let away = warm.with(&shelf, |store, nodes| nodes.edit(store, tree, &edits(&tried))).unwrap();
        let tried = warm.with(&shelf, |store, nodes| nodes.write(store, away)).unwrap();
        shelf.put(&mut warm.known, &tried);
        // The nodes of that stay for a while, or go at once
        if batch % 2 == 0 {
            to(&mut shelf, &mut warm);
        }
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
            // The warm one may have given exactly these when it tried
            let given = tops.is_empty() && batch % 6 == 3;
            assert!(given || new.is_empty() == (edits.is_empty() || instance.store.digest(after) == root));
            shelf.put(&mut instance.known, &new);
            tops.push(instance.known.0[&instance.store.digest(after)]);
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

#[test]
fn a_state_in_nodes_is_the_state() {
    for seed in 1..=12 {
        history(seed * 7919, seed % 2 == 0, CUT, 40, 60, seed % 3 > 0);
    }
}

#[test]
fn small_nodes_make_many_levels() {
    for seed in 1..=12 {
        history(seed * 104_729, seed % 2 == 0, 300, 30, 60, seed % 3 > 0);
    }
}

/// A state of some size: its nodes, its top one and its root.
fn some(shelf: &mut Shelf, keys: &[(u32, Key)], rows: usize) -> (Digest, [u8; 32], Model) {
    some_cut(shelf, keys, rows, CUT)
}
fn some_cut(shelf: &mut Shelf, keys: &[(u32, Key)], rows: usize, cut: usize) -> (Digest, [u8; 32], Model) {
    let (mut random, mut model, mut one) = (Random(5), Model::default(), Instance::new(keys, cut));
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
        let (root, top, model) = some(&mut shelf, &keys, 1500);
        let mut random = Random(77);
        let mut one = Instance::new(&keys, CUT);
        let mut tree = one.open(&shelf, &root, top);
        let (mut refused, mut taken, mut given) = (0, 0, Vec::new());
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
                match random.below(5) {
                    0 => { wrong.truncate(random.below(right.len())); }
                    1 => { let at = random.below(right.len() + 1); wrong.insert(at, random.below(12) as u8); }
                    2 => { let at = random.below(right.len()); wrong[at] = random.below(12) as u8; }
                    3 => { let at = random.below(right.len()); wrong[at] ^= 1 << random.below(8); }
                    // What a link says of level, of size and of what is in the part
                    _ => {
                        let links = &shelf.nodes[&one.known.0[&digest]].1;
                        let sizes: Vec<usize> = (0..right.len().saturating_sub(35)).filter(|at| links.iter().any(|link| right[*at] == CLOSED && shelf.digests[link][..] == right[at + 4..at + 36])).collect();
                        if !sizes.is_empty() { wrong[sizes[random.below(sizes.len())] + 1 + random.below(3)] ^= 1 << random.below(8); }
                    }
                }
                if wrong == *right { continue }
                match one.nodes.load(&mut one.store, &digest, &wrong) {
                    Err(Error::Witness(_)) => refused += 1,
                    // Another number of a key, one that nobody has
                    Err(Error::Key(at)) => assert!(at == digest && !keys.is_empty()),
                    // Only that is in no digest. It shows with the node behind it
                    Ok(()) => {
                        taken += 1;
                        let open: Vec<Digest> = one.nodes.closed.keys().copied().collect();
                        let lied = shelf.nodes[&one.known.0[&digest]].1.iter().any(|child| {
                            open.iter().any(|digest| one.nodes.load(&mut one.store, digest, &shelf.nodes[child].0) == Err(Error::Witness("it is not cut as the tree cuts it")))
                        });
                        assert!(lied);
                        // Such a copy of the state is done for
                        one = Instance::new(&keys, CUT);
                        tree = one.open(&shelf, &root, top);
                        for (digest, id) in &given {
                            one.known.0.insert(*digest, *id);
                            one.nodes.load(&mut one.store, digest, &shelf.nodes[id].0).unwrap();
                        }
                        break;
                    }
                    other => panic!("{other:?}"),
                }
            }
            one.nodes.load(&mut one.store, &digest, right).unwrap();
            given.push((digest, one.known.0[&digest]));
        }
        assert!(refused > 200 && taken > 0 && taken < refused / 5, "{refused} refused, {taken} taken");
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

/// Whoever has only the way to a row can change it, and what they write is that way: nothing beside it is loaded or written again.
#[test]
fn a_change_loads_and_writes_only_the_way() {
    let mut shelf = Shelf::default();
    let (root, top, model) = some(&mut shelf, &[], 3000);
    let all = shelf.below(top).len();
    let k = model.maps[0].iter().find(|(_, row)| row.len() < 200).unwrap().0;
    let change = [(vec![layout::text("accounts"), k.clone()], Some(Item::Value(bytes(&[7; 20]))))];
    let mut warm = None;
    for whole in [false, true] {
        let mut one = Instance { nodes: Nodes::public(), ..Instance::new(&[], CUT) };
        let tree = one.open(&shelf, &root, top);
        if whole {
            load_all(&shelf, &mut one);
        }
        let before = one.loaded;
        let next = one.with(&shelf, |store, nodes| nodes.edit(store, tree, &edits(&change))).unwrap();
        let way = one.loaded - before;
        let made = one.with(&shelf, |store, nodes| nodes.write_after(store, next, Some(tree))).unwrap();
        assert_eq!(one.loaded - before, way, "to write it loads more than to change it");
        assert!(way <= 4 && made.len() <= 4 && all > 20, "{way} loaded and {} written of {all}", made.len());
        // Warm and cold alike
        let made: Vec<_> = made.into_iter().map(|node| (node.digest, node.bytes)).collect();
        assert_eq!(*warm.get_or_insert_with(|| made.clone()), made);
    }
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
    // Short values, ones that would fill most of a node, lists and long ones, side by side; and an item of a list that is the same as one of them
    let large = |n: usize| [&[0xa2, 0x61, b'x'][..], &row(n, 3000), &[0x61, b'y', 0x80]].concat();
    let value = |n: usize| match n % 4 {
        0 => row(n, 20),
        1 => large(n),
        2 => [head(4, 3), large(n - 1), row(n, 2000), row(n, 10)].concat(),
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
        let (path, to) = ([layout::text("topic"), layout::text("t13")], [&[0x82][..], &row(1, 2500), &[0xa0]].concat());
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

/// Loads all there is, until a node is refused.
fn load_until(shelf: &Shelf, one: &mut Instance) -> Result<usize> {
    let mut loaded = 0;
    loop {
        let open = one.nodes.closed.iter().find(|(_, spots)| !spots.is_empty()).map(|(digest, _)| *digest);
        let Some(digest) = open else { return Ok(loaded) };
        if let Some((node, at)) = one.nodes.place_of(&digest) {
            one.known.0.insert(digest, shelf.nodes[&one.known.0[&node]].1[at as usize]);
        }
        one.nodes.load(&mut one.store, &digest, &shelf.nodes[&one.known.0[&digest]].0)?;
        loaded += 1;
    }
}

/// Whoever reads a state has the same work, whoever served it: a state that somebody cut in another way is none.
#[test]
fn another_cut_is_refused() {
    const OTHER: Result<usize> = Err(Error::Witness("it is not cut as the tree cuts it"));
    for keys in [vec![], all_keys(2)] {
        for (cut, reads) in [(300, CUT), (CUT, 300), (CUT / 2, CUT), (CUT, CUT / 2), (CUT, CUT)] {
            let mut shelf = Shelf::default();
            let (root, top, _) = some_cut(&mut shelf, &keys, 1500, cut);
            let mut one = Instance::new(&keys, reads);
            one.open(&shelf, &root, top);
            let read = load_until(&shelf, &mut one);
            if cut == reads { assert!(read.unwrap() > 5) } else { assert_eq!(read, OTHER, "cut at {cut}, read at {reads}") }
        }
        // Two nodes in one: a part that is a link, written out in its place, with the links it has
        let mut shelf = Shelf::default();
        let (root, top, _) = some(&mut shelf, &keys, 1500);
        let mut joined = 0;
        for (id, (bytes, links)) in &shelf.nodes {
            for at in 0..bytes.len().saturating_sub(35) {
                let Some(n) = links.iter().position(|link| bytes[at] == CLOSED && shelf.digests[link][..] == bytes[at + 4..at + 36]) else { continue };
                let child = &shelf.nodes[&links[n]];
                let bytes = [&bytes[..at], &child.0[1..], &bytes[at + 36..]].concat();
                if !matches!(child.0[0], MAP_PART | LIST_PART | TOP) || bytes.len() > MAX_NODE {
                    continue;
                }
                let mut other = Shelf { nodes: shelf.nodes.clone(), digests: HashMap::new() };
                other.nodes.insert(*id, (bytes, [&links[..n], &child.1, &links[n + 1..]].concat()));
                let mut one = Instance::new(&keys, CUT);
                one.open(&other, &root, top);
                assert_eq!(load_until(&other, &mut one), OTHER);
                joined += 1;
            }
        }
        assert!(joined > 5, "{joined}");
    }
}

/// A value that is large and holds a map or a list has a node of its own, and nothing else has one that way.
#[test]
fn a_value_is_cut_off_only_where_it_has_to_be() {
    const OTHER: Result<usize> = Err(Error::Witness("it is not cut as the tree cuts it"));
    let row = |n: u8, size: usize| bytes(&vec![n; size]);
    let name = |n: u8| [&[0x61][..], &[n]].concat();
    // As a node counts them: 27 bytes and those of the row
    let holds = |n: u8, size: usize| [&[0x82][..], &row(n, size - 27), &[0x80]].concat();
    let flat = |n: u8, size: usize| [&[0x81][..], &row(n, size - 18)].concat();
    let quarter = CUT / 4;
    let parts = [(b'a', holds(1, quarter)), (b'b', holds(2, quarter + 1)), (b'c', flat(3, quarter + 1)), (b'd', row(4, quarter)), (b'e', holds(5, 40))];
    let state = [&[0xa5][..], &parts.iter().flat_map(|(n, value)| [name(*n), value.clone()].concat()).collect::<Vec<u8>>()].concat();
    let (mut shelf, mut one) = (Shelf::default(), Instance::new(&[], CUT));
    one.nodes.takes_states = false;
    let tree = one.nodes.build(&mut one.store, &state).unwrap();
    let new = one.nodes.write(&one.store, tree).unwrap();
    let (root, top) = (one.store.digest(tree), shelf.put(&mut one.known, &new).unwrap());
    let read = |shelf: &Shelf, top| {
        let mut other = Instance::new(&[], CUT);
        other.nodes.takes_states = false;
        other.open(shelf, &root, top);
        load_until(shelf, &mut other)
    };
    // `b` alone has one
    assert_eq!((new.len(), read(&shelf, top)), (2, Ok(2)));
    let place = |value: &[u8]| {
        let mut alone = Instance::new(&[], CUT);
        let tree = alone.nodes.build(&mut alone.store, value).unwrap();
        (alone.nodes.write(&alone.store, tree).unwrap()[0].bytes[1..].to_vec(), alone.store.digest(tree))
    };
    let whole = &shelf.nodes[&top];
    for (at, (_, value)) in parts.iter().enumerate() {
        let (written, digest) = place(value);
        let linked = [&[STATE][..], &digest].concat();
        let (from, to, links) = if at == 1 { (&linked, &written, vec![]) } else { (&written, &linked, vec![[9; 32]; 1]) };
        let begins = whole.0.windows(from.len()).position(|bytes| bytes == &from[..]).unwrap();
        // The links stand in the order in which a node names them
        let b = whole.0.windows(33).position(|bytes| bytes == &[&[STATE][..], &place(&parts[1].1).1].concat()[..]).unwrap();
        let links = if at == 1 { links } else if begins < b { [&links[..], &whole.1].concat() } else { [&whole.1, &links[..]].concat() };
        let mut other = Shelf { nodes: shelf.nodes.clone(), digests: HashMap::new() };
        other.nodes.insert([8; 32], ([&whole.0[..begins], to, &whole.0[begins + from.len()..]].concat(), links));
        other.nodes.insert([9; 32], ([&[TOP][..], &written].concat(), vec![]));
        assert_eq!(read(&other, [8; 32]), OTHER, "{at}");
    }
}

/// A digest names one node, wherever that stands.
#[test]
fn the_same_part_has_the_same_nodes_everywhere() {
    let row = |n: usize, size: usize| bytes(&vec![n as u8; size]);
    let name = |n: usize| [&[0x62][..], &[33 + (n / 14) as u8, 40 + (n % 14) as u8]].concat();
    let map = |rows: usize, value: &dyn Fn(usize) -> Vec<u8>| [&head(5, rows)[..], &(0..rows).flat_map(|n| [name(n), value(n)].concat()).collect::<Vec<u8>>()].concat();
    // Rows that are plain, that hold a list, and tables of such
    let table = map(120, &|n| match n % 3 { 0 => row(n, 600 + n), 1 => [&[0x82][..], &row(n, 900 + 2 * n), &[0x80]].concat(), _ => row(n, 9) });
    let topic = map(3, &|n| if n < 2 { table.clone() } else { row(n, 700) });
    let nodes = |state: &[u8]| {
        let (mut shelf, mut one) = (Shelf::default(), Instance::new(&[], CUT));
        one.nodes.takes_states = false;
        let tree = one.nodes.build(&mut one.store, state).unwrap();
        let new = one.nodes.write(&one.store, tree).unwrap();
        let (root, top) = (one.store.digest(tree), shelf.put(&mut one.known, &new).unwrap());
        let mut other = Instance::new(&[], CUT);
        other.nodes.takes_states = false;
        other.open(&shelf, &root, top);
        assert_eq!(load_until(&shelf, &mut other), Ok(new.len()));
        new.into_iter().map(|node| (node.digest, node.bytes)).collect::<HashMap<_, _>>()
    };
    let alone = nodes(&topic);
    assert!(alone.len() > 40, "{}", alone.len());
    let copied = [&[0xa2, 0x61, b't'][..], &table, &[0x61, b'x', 0xa1, 0x61, b'y'], &table].concat();
    for around in [[&[0xa1, 0x61, b't', 0xa1, 0x61, b'x'][..], &topic].concat(), [&[0x82][..], &row(1, 5), &topic].concat(), [&[0x81, 0xa1, 0x61, b'x', 0x82, 0x01][..], &topic].concat(), copied] {
        let all = nodes(&around);
        let theirs = if around[1] == 0x61 && around[2] == b't' && around[0] == 0xa2 { nodes(&table) } else { alone.clone() };
        for (digest, bytes) in &theirs {
            // The whole of it is written out where there is room for it, and not in a node of its own
            assert!(all.get(digest).map_or(bytes[0] == TOP, |there| there == bytes));
        }
    }
}

/// A state can be an item of a list in the next one, and has the same node there.
#[test]
fn a_state_that_becomes_an_item_keeps_its_node() {
    let (mut shelf, mut one) = (Shelf::default(), Instance::new(&[], 100));
    let long = |n: u8| bytes(&[n; 90]);
    let state = [&[0x82][..], &long(1), &long(2)].concat();
    let first = one.nodes.build(&mut one.store, &state).unwrap();
    let new = one.nodes.write(&one.store, first).unwrap();
    shelf.put(&mut one.known, &new);
    let second = one.nodes.build(&mut one.store, &[&[0x82][..], &state, &long(3)].concat()).unwrap();
    let new = one.nodes.write(&one.store, second).unwrap();
    let top = shelf.put(&mut one.known, &new).unwrap();
    let mut other = Instance::new(&[], 100);
    other.open(&shelf, &one.store.digest(second), top);
    assert!(load_until(&shelf, &mut other).unwrap() > 2);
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
                        let path = [&inside[..], std::slice::from_ref(step)].concat();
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

/// The keys of a map, `most` at a time, with everything loaded that it asks for.
fn listed(shelf: &Shelf, one: &mut Instance, tree: Id, name: &str, most: usize) -> Vec<Vec<u8>> {
    let (path, mut all) = ([layout::text(name)], Vec::<Vec<u8>>::new());
    loop {
        match one.nodes.list(&mut one.store, tree, &path, all.last().map(|key| &key[..]), most).unwrap() {
            Listed::Nothing => panic!("a map stands there"),
            Listed::Lacking(lacking) => for digest in lacking {
                let mut asked = false;
                one.with(shelf, |_, _| if core::mem::replace(&mut asked, true) { Ok(()) } else { Err(Error::Missing(digest)) }).unwrap();
            },
            Listed::Keys(keys) => {
                let last = keys.len() < most;
                all.extend(keys);
                if last {
                    return all;
                }
            }
        }
    }
}

#[test]
fn a_map_is_listed_alike_warm_and_cold_in_any_steps() {
    for private in [false, true] {
        let keys = if private { all_keys(2) } else { vec![] };
        let mut shelf = Shelf::default();
        let (root, top, model) = some_cut(&mut shelf, &keys, 300, 300);
        let mut lists = Vec::new();
        for most in [1, 7, 10_000] {
            let mut one = Instance::new(&keys, 300);
            let tree = one.open(&shelf, &root, top);
            lists.push(listed(&shelf, &mut one, tree, "accounts", most));
            // And once more, with all of it here
            lists.push(listed(&shelf, &mut one, tree, "accounts", most));
        }
        assert!(lists.windows(2).all(|two| two[0] == two[1]));
        let mut sorted = lists[0].clone();
        sorted.sort();
        assert_eq!(sorted, model.maps[0].keys().cloned().collect::<Vec<_>>());
        // With a node missing in the middle nothing is said, not even the keys before it
        let mut one = Instance::new(&keys, 300);
        let tree = one.open(&shelf, &root, top);
        one.with(&shelf, |store, _| store.at(tree, &[layout::text("accounts")])).unwrap();
        assert!(matches!(one.nodes.list(&mut one.store, tree, &[layout::text("accounts")], None, 10_000).unwrap(), Listed::Lacking(all) if !all.is_empty()));
        one.with(&shelf, |store, _| store.at(tree, &[layout::text("nobody")])).unwrap();
        assert_eq!(one.nodes.list(&mut one.store, tree, &[layout::text("nobody")], None, 5).unwrap(), Listed::Nothing);
    }
}

#[test]
fn what_is_written_after_a_state_is_enough_for_whoever_has_only_that() {
    for seed in 1..=10 {
        let (mut random, mut shelf, mut model) = (Random(seed * 32_452_843), Shelf::default(), Model::default());
        let cut = if seed % 2 == 0 { 300 } else { CUT };
        let new = || Instance { nodes: Nodes::public().with_cut(cut), ..Instance::new(&[], cut) };
        let mut one = new();
        let mut tree = one.nodes.build(&mut one.store, &Model::empty()).unwrap();
        let first = one.nodes.write_after(&one.store, tree, None).unwrap();
        let mut top = shelf.put(&mut one.known, &first).unwrap();
        for _ in 0..25 {
            let edits_now = model.change(&mut random, 40);
            let next = one.with(&shelf, |store, nodes| nodes.edit(store, tree, &edits(&edits_now))).unwrap();
            let made = one.with(&shelf, |store, nodes| nodes.write_after(store, next, Some(tree))).unwrap();
            if !made.is_empty() {
                // Whoever keeps the nodes has those of the state before, and gets these
                let mut has = shelf.below(top);
                top = shelf.put(&mut one.known, &made).unwrap();
                has.extend(made.iter().map(|node| one.known.0[&node.digest]));
                assert!(shelf.below(top).is_subset(&has));
            }
            tree = next;
            // Whole from what the shelf has now
            let mut cold = new();
            let root = one.store.digest(tree);
            let there = cold.open(&shelf, &root, top);
            load_all(&shelf, &mut cold);
            model.check(&shelf, &mut cold, there, &mut random, 10);
        }
    }
}
