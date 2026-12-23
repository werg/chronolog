//! The vectors that the TypeScript oracle writes (packages/state-tree/vectors/tree-v1.json): the same roots, the same witness bytes and the
//! same refusals.

use chronolog_tree::*;
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../packages/state-tree/vectors/tree-v1.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}
fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn digest(v: &Value) -> Digest {
    hex(v).try_into().unwrap()
}
fn list(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap()
}
fn step(v: &Value) -> Vec<u8> {
    if let Some(t) = v.get("text") {
        layout::text(t.as_str().unwrap())
    } else if let Some(n) = v.get("number") {
        layout::number(n.as_str().unwrap().parse().unwrap())
    } else {
        [vec![2], hex(&v["bytes"])].concat()
    }
}
fn path(v: &Value) -> Vec<Vec<u8>> {
    list(v).iter().map(step).collect()
}
fn state_key(v: &Value) -> Key {
    Key::root(&hex(&v["stateKey"]).try_into().unwrap())
}
/// The state keys of a case, the oldest first, or the one that most of them have.
fn state_keys(v: &Value, case: &Value) -> StateKeys {
    let all = case.get("stateKeys").map_or_else(|| vec![state_key(v)], |all| list(all).iter().map(|k| Key::root(&digest(k))).collect());
    StateKeys::new(&all).unwrap()
}
/// The keys somebody has: `keys` those of an edit, `stateKeys` those of the state, or none.
enum Has { None, State(StateKeys), Edit(EditKeys) }
impl Has {
    fn of(v: &Value) -> Self {
        match (v.get("keys"), v.get("stateKeys")) {
            (Some(keys), _) => Has::Edit(EditKeys::read(&hex(keys)).unwrap()),
            (_, Some(_)) => Has::State(state_keys(v, v)),
            _ => Has::None,
        }
    }
    fn keys(&self) -> Option<Keys<'_>> {
        match self { Has::None => None, Has::State(k) => Some(Keys::State(k)), Has::Edit(k) => Some(Keys::Edit(k)) }
    }
}
/// The states that several keys wrote: built under the first, then changed under one after another.
fn written(store: &mut Store, w: &Value) -> Id {
    let all: Vec<Key> = list(&w["stateKeys"]).iter().map(|k| Key::root(&digest(k))).collect();
    let mut tree = store.build(&hex(&w["state"]), Some(&all[0])).unwrap();
    for s in list(&w["steps"]) {
        let keys = StateKeys::new(&all[..=s["with"].as_u64().unwrap() as usize]).unwrap();
        let next = with_edits(&s["edits"], |e| store.edit(tree, e, Some(Keys::State(&keys)))).unwrap();
        assert_eq!(store.digest(next), digest(&s["root"]), "{}", s["why"]);
        store.release(tree);
        tree = next;
    }
    tree
}
fn with_edits<T>(v: &Value, run: impl FnOnce(&[Edit]) -> T) -> T {
    let paths: Vec<_> = list(v).iter().map(|e| path(&e["path"])).collect();
    let values: Vec<_> = list(v).iter().map(|e| e.get("state").map(hex)).collect();
    let records: Vec<Option<[u8; 64]>> = list(v).iter().map(|e| e.get("record").map(|r| hex(r).try_into().unwrap())).collect();
    let edits: Vec<Edit> = paths.iter().zip(values.iter().zip(&records)).map(|(path, what)| Edit { path, what: match what {
        (Some(value), _) => What::Value(value),
        (_, Some(record)) => What::Record(record),
        _ => What::Gone,
    } }).collect();
    run(&edits)
}
const WIDE: Limits = Limits { bytes: 1 << 24, nodes: 1 << 20 };

#[test]
fn keys_places_and_nodes() {
    let v = vectors();
    assert_eq!(v["format"], FORMAT);
    let uses = [
        ("key", "key", keys::KEY), ("mapInner", "map-inner", keys::MAP_INNER), ("mapLeaf", "map-leaf", keys::MAP_LEAF), ("listInner", "list-inner", keys::LIST_INNER),
        ("top", "top", keys::TOP), ("value", "value", keys::VALUE), ("piece", "piece", keys::PIECE),
        ("record", "record", keys::RECORD), ("secret", "secret", keys::SECRET), ("inside", "inside", keys::INSIDE),
        ("salt", "salt", keys::SALT), ("blind", "blind", keys::BLIND), ("editKeys", "edit-keys", keys::EDIT_KEYS),
        ("commitment", "commitment", keys::COMMITMENT), ("tag", "tag", keys::TAG),
    ];
    assert_eq!(uses.len(), v["uses"].as_object().unwrap().len());
    for (name, text, key) in uses {
        assert_eq!(digest(&v["uses"][name]), key, "{name}");
        assert_eq!(*blake3::hash(format!("{FORMAT}/{text}").as_bytes()).as_bytes(), key, "{name}");
    }
    for e in list(&v["empty"]["list"]) {
        assert_eq!(*empties(e["level"].as_u64().unwrap() as u32).last().unwrap(), digest(&e["root"]));
    }
    for k in list(&v["keys"]) {
        assert_eq!(step(&k["key"]), hex(&k["bytes"]));
        assert_eq!(layout::place(&hex(&k["bytes"])), digest(&k["place"]));
    }
    for t in list(&v["tops"]) {
        let kind = [Kind::Map, Kind::List, Kind::Text, Kind::Bytes][t["kind"].as_u64().unwrap() as usize - 1];
        assert_eq!(layout::top(&digest(&t["root"]), kind, t["count"].as_u64().unwrap()), digest(&t["digest"]));
    }
    for l in list(&v["lists"]) {
        let items: Vec<Digest> = list(&l["items"]).iter().map(digest).collect();
        assert_eq!(DenseList::new(items.clone()).root(), digest(&l["root"]));
        assert_eq!(layout::list_root(items), digest(&l["root"]));
    }
    for r in list(&v["records"]) {
        assert_eq!(record(&hex(&r["bytes"]).try_into().unwrap()), digest(&r["digest"]));
    }
    // Each place lies in the one before
    let mut around: Option<Digest> = None;
    for p in list(&v["places"]) {
        let (secret, inside) = (digest(&p["secret"]), digest(&p["inside"]));
        match around {
            None => assert_eq!(state_key(&v), Key { secret, inside }),
            Some(around) => {
                let last = path(&p["path"]).pop().unwrap();
                let at = layout::index(&last, u64::MAX).map_or_else(|| layout::At::Member(layout::place(&last)), layout::At::Item);
                assert_eq!((layout::secret(&around, &at), layout::inside(&around, &at)), (secret, inside));
            }
        }
        let one = layout::value(&hex(&p["state"]));
        let salt = layout::salt(&secret, &one);
        assert_eq!((salt, layout::blind(&salt, &one)), (digest(&p["salt"]), digest(&p["blind"])));
        around = Some(inside);
    }
}

#[test]
fn states_changes_and_refusals() {
    let v = vectors();
    let key = state_key(&v);
    let mut store = Store::new();
    let states = list(&v["states"]);
    for s in states.iter().chain(list(&v["deepStates"])) {
        let state = hex(&s["state"]);
        for (key, name) in [(None, "digest"), (Some(&key), "private")] {
            let tree = store.build(&state, key).unwrap();
            assert_eq!(store.digest(tree), digest(&s[name]), "{}", s["state"]);
            store.release(tree);
        }
    }
    for s in list(&v["refusedStates"]) {
        assert!(matches!(store.build(&hex(&s["state"]), None), Err(Error::Value(_))), "{}", s["why"]);
    }
    assert_eq!(store.nodes(), 0);
    let sample = hex(&states.last().unwrap()["state"]);
    for p in list(&v["proofs"]) {
        let (root, proof, path) = (digest(&p["root"]), hex(&p["proof"]), path(&p["path"]));
        // The same bytes from here
        let key = (p["private"] == true).then_some(&key);
        let tree = store.build(&sample, key).unwrap();
        assert_eq!(store.prove(tree, &path, true).unwrap(), proof, "{}", p["path"]);
        assert_eq!(store.prove(tree, &path, false), if p["neighbours"] == true { Err(Error::Neighbour) } else { Ok(proof.clone()) }, "{}", p["path"]);
        let shown = store.open_witness(&root, &proof, WIDE).unwrap();
        match store.get(shown, &path).unwrap() {
            Answer::Nothing => assert_eq!(p["answer"], false),
            Answer::Value(d, bytes) => assert_eq!((d, bytes.to_vec()), (digest(&p["answer"]["digest"]), hex(&p["answer"]["value"]))),
            Answer::Record(..) => unreachable!(),
            Answer::Container(d, kind, count) => {
                assert_eq!((d, count), (digest(&p["answer"]["digest"]), p["answer"]["count"].as_u64().unwrap()));
                assert_eq!(p["answer"]["found"], format!("{kind:?}").to_lowercase());
            }
        }
        // Any changed byte, and any shorter form, is refused
        for i in (0..proof.len()).step_by(1 + proof.len() / 300) {
            let mut bad = proof.clone();
            bad[i] ^= 1;
            assert!(matches!(store.open_witness(&root, &bad, WIDE), Err(Error::Witness(_))), "byte {i}");
            assert!(matches!(store.open_witness(&root, &proof[..i], WIDE), Err(Error::Witness(_))));
        }
        store.release(shown);
        store.release(tree);
    }
    for r in list(&v["refused"]) {
        let refused = store.open_witness(&digest(&r["root"]), &hex(&r["proof"]), WIDE);
        assert!(matches!(refused, Err(Error::Witness(_))), "{}", r["why"]);
    }
    for r in list(&v["missing"]) {
        let tree = store.open_witness(&digest(&r["root"]), &hex(&r["proof"]), WIDE).unwrap();
        assert!(matches!(store.get(tree, &path(&r["path"])), Err(Error::Missing(_))), "{}", r["why"]);
        store.release(tree);
    }
    for s in list(&v["shown"]) {
        let tree = store.open_witness(&digest(&s["root"]), &hex(&s["proof"]), WIDE).unwrap();
        assert!(matches!(store.get(tree, &path(&s["path"])), Ok(Answer::Value(_, b)) if b == hex(&s["value"])), "{}", s["why"]);
        store.release(tree);
    }
    for r in list(&v["refusedEdits"]) {
        let tree = store.build(&hex(&r["state"]), None).unwrap();
        let nodes = store.nodes();
        assert!(matches!(with_edits(&r["edits"], |e| store.edit(tree, e, None)), Err(Error::Edit(_))), "{}", r["why"]);
        assert_eq!(store.nodes(), nodes);
        store.release(tree);
    }
    for r in list(&v["refusedKeys"]) {
        let tree = store.build(&hex(&r["state"]), (r["private"] == true).then_some(&key)).unwrap();
        let done = with_edits(&r["edits"], |e| store.edit(tree, e, Has::of(r).keys()));
        // No verdict from somebody whose state keys do not open the state
        if r["lacks"] == true { assert_eq!(done, Err(Error::Key(store.digest(tree))), "{}", r["why"]) } else { assert!(matches!(done, Err(Error::Edit(_))), "{}", r["why"]) }
        store.release(tree);
    }
    for (state, c) in list(&v["changes"]).iter().map(|c| (sample.clone(), c)).chain(list(&v["smallChanges"]).iter().enumerate().map(|(i, c)| ([&[0x82, 1, 2][..], &[0x85, 1, 2, 3, 4, 5], &[0x82, 1, 2]][i % 3].to_vec(), c))) {
        let key = (c["private"] == true).then_some(&key);
        let mine = StateKeys::new(&[state_key(&v)]).unwrap();
        let all = key.map(|_| Keys::State(&mine));
        let whole = store.build(&state, key).unwrap();
        assert_eq!(store.digest(whole), digest(&c["root"]));
        store.start_recording();
        let next = with_edits(&c["edits"], |e| store.edit(whole, e, all)).unwrap();
        assert_eq!(store.recorded(whole, true).unwrap(), hex(&c["witness"]));
        assert_eq!(store.digest(next), digest(&c["after"]));
        store.start_recording();
        let again = with_edits(&c["edits"], |e| store.edit(whole, e, all)).unwrap();
        assert_eq!(store.recorded(whole, false).is_err(), c["neighbours"] == true);
        // What a judge gets: the witness, and the keys of this edit
        let some = key.map(|_| with_edits(&c["edits"], |e| store.keys_of_edit(whole, e, &mine)).unwrap());
        if let Some(some) = &some {
            assert_eq!((some.bytes(), some.hash()), (hex(&c["keys"]), digest(&c["keysHash"])));
            assert_eq!(EditKeys::read(&some.bytes()).as_ref(), Ok(some));
        }
        let part = store.open_witness(&digest(&c["root"]), &hex(&c["witness"]), WIDE).unwrap();
        let after = with_edits(&c["edits"], |e| store.edit(part, e, some.as_ref().map(Keys::Edit))).unwrap();
        assert_eq!(store.digest(after), digest(&c["after"]));
        for id in [whole, next, again, part, after] {
            store.release(id);
        }
    }
    assert_eq!(store.nodes(), 0);
}

/// A small generator, so that the tests need no crate for it.
struct Dice(u64);
impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % sides
    }
}

#[test]
fn bytes_of_any_length_hash_as_the_library_does() {
    let input: Vec<u8> = (0..20_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let key = &keys::VALUE;
    for size in (0..200).chain([1007, 1008, 1009, 1023, 1024, 1025, 2047, 2048, 2049, 3072, 3073, 4096, 4097, 5120, 7000, 20_000]) {
        assert_eq!(hash::bytes(key, &input[..size]), *blake3::keyed_hash(key, &input[..size]).as_bytes(), "{size}");
    }
}

#[test]
fn numbers_have_one_form() {
    let double = |f: f64| [&[0xfb][..], &f.to_bits().to_be_bytes()].concat();
    for f in [1.5, -0.1, 1e300, 9_007_199_254_740_992.0, f64::MIN_POSITIVE, 5e-324] {
        assert!(cbor::plain(&double(f)), "{f}");
    }
    for f in [0.0, -0.0, 1.0, -7.0, 9_007_199_254_740_991.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(!cbor::plain(&double(f)), "{f}");
    }
    // Half and single precision, a simple value written long, undefined
    for bad in [&[0xf9, 0x3e, 0][..], &[0xfa, 0x3f, 0xc0, 0, 0], &[0xf8, 0xf5], &[0xf7]] {
        assert!(!cbor::plain(bad));
    }
}

#[test]
fn a_dense_list_traces_every_change() {
    let mut dice = Dice(7);
    for _ in 0..200 {
        let count = dice.roll(40);
        let item = |n: u64| layout::value(&[0x18, 24 + (n % 200) as u8]);
        let mut items: Vec<Digest> = (0..count).map(item).collect();
        let mut dense = DenseList::new(items.clone());
        for _ in 0..4 {
            let before = items.len() as u64;
            let grow = dice.roll(20);
            let mut changes: Vec<(u64, Digest)> = (0..grow).map(|i| (before + i, item(dice.roll(200)))).collect();
            for i in 0..before {
                if dice.roll(5) == 0 {
                    changes.push((i, item(dice.roll(200))));
                }
            }
            changes.reverse();
            let old = dense.clone();
            let trace = dense.update_many(&changes).unwrap();
            changes.sort_by_key(|c| c.0);
            for (i, d) in &changes {
                if *i < before { items[*i as usize] = *d } else { items.push(*d) }
            }
            assert_eq!(dense.root(), DenseList::new(items.clone()).root());
            assert_eq!(dense.root(), layout::list_root(items.clone()));
            // The trace alone leads from the old children to the new root
            for t in &trace {
                assert_eq!(hash::pair(&keys::LIST_INNER, &t.old[0], &t.old[1]), t.before);
                assert_eq!(hash::pair(&keys::LIST_INNER, &t.new[0], &t.new[1]), t.after);
                for side in 0..2 {
                    let place = t.index * 2 + side as u64;
                    let below = if t.level == 1 { changes.iter().find(|c| c.0 == place).map(|c| c.1) }
                        else { trace.iter().find(|u| u.level + 1 == t.level && u.index == place).map(|u| u.after) };
                    assert_eq!(t.new[side], below.unwrap_or(t.old[side]));
                }
            }
            if let Some(last) = trace.last() {
                assert_eq!(last.after, dense.root());
                if old.depth() == dense.depth() {
                    assert_eq!(last.before, old.root());
                }
            }
            for i in 0..items.len() as u64 {
                let up = dense.path(i).iter().enumerate().fold(items[i as usize], |d, (l, s)| {
                    if i >> l & 1 == 1 { hash::pair(&keys::LIST_INNER, s, &d) } else { hash::pair(&keys::LIST_INNER, &d, s) }
                });
                assert_eq!(up, dense.root());
            }
        }
        assert!(dense.update_many(&[(items.len() as u64 + 1, EMPTY)]).is_err());
        assert!(dense.update_many(&[(items.len() as u64, EMPTY), (items.len() as u64, EMPTY)]).is_err());
    }
}

#[test]
fn a_state_has_a_greatest_depth() {
    let mut store = Store::new();
    let nested = |n: usize| [vec![0x81; n], vec![0]].concat();
    let whole = store.build(&nested(256), None).unwrap();
    assert!(store.build(&nested(257), None).is_err());
    // Nor does it get deeper by edits
    let path = vec![layout::number(0); 255];
    assert!(store.edit(whole, &[Edit { path: &path, what: What::Value(&nested(1)) }], None).is_ok());
    assert!(store.edit(whole, &[Edit { path: &path, what: What::Value(&nested(2)) }], None).is_err());
}

#[test]
fn what_fails_leaves_nothing_behind() {
    let mut store = Store::new();
    let tree = store.build(&[0x83, 1, 2, 3], None).unwrap();
    let nodes = store.nodes();
    let at = |i| vec![layout::number(i)];
    let (first, second, third, fifth) = (at(0), at(1), at(2), at(4));
    let one = What::Value(&[1]);
    for edits in [
        &[Edit { path: &first, what: What::Gone }][..],
        &[Edit { path: &second, what: What::Gone }, Edit { path: &third, what: one }],
        &[Edit { path: &fifth, what: one }],
        &[Edit { path: &first, what: one }, Edit { path: &first, what: one }],
        &[Edit { path: &first, what: What::Value(&[0x18, 1]) }],
        &[Edit { path: &first, what: What::Value(&[1, 1]) }],
        &[Edit { path: &[], what: What::Gone }],
    ] {
        assert!(store.edit(tree, edits, None).is_err());
        assert_eq!(store.nodes(), nodes);
    }
    let shorter = store.edit(tree, &[Edit { path: &second, what: What::Gone }, Edit { path: &third, what: What::Gone }], None).unwrap();
    let expected = store.build(&[0x81, 1], None).unwrap();
    assert_eq!(store.digest(shorter), store.digest(expected));
}

#[test]
fn keys_ground_to_crowd_a_place_do_not_pass_the_bound() {
    // Someone who knows the victim's key tries keys until their places share ever more bits with it. The worst places are in witness.rs
    let victim = layout::place(&layout::text("victim"));
    let shared = |place: &Digest| victim.iter().zip(place).map(|(a, b)| (a ^ b).leading_zeros()).scan(true, |on, z| { let was = *on; *on = z == 8; was.then_some(z) }).sum::<u32>();
    let mut found: Vec<Option<String>> = vec![None; 17];
    for i in 0..1_000_000u32 {
        let key = format!("k{i}");
        if let Some(slot) = found.get_mut(shared(&layout::place(&layout::text(&key))) as usize) {
            slot.get_or_insert(key);
        }
    }
    let mut store = Store::new();
    let empty = store.build(&[0xa0], None).unwrap();
    let big = [&[0x59, 0x10, 0x00][..], &[7; 4096]].concat();
    let paths: Vec<Vec<Vec<u8>>> = found.iter().map(|k| vec![layout::text(k.as_ref().unwrap())]).collect();
    let edits: Vec<Edit> = paths.iter().map(|path| Edit { path, what: What::Value(&big) }).collect();
    let tree = store.edit(empty, &edits, None).unwrap();
    let proof = store.prove(tree, &[layout::text("victim")], true).unwrap();
    // The path really is as long as they made it, and not a byte of what they stored is in it
    assert!(proof.len() > 17 * 33 && proof.len() < 17 * 34 + 150, "{}", proof.len());
    assert!(proof.len() <= Limits::of(1, 1, 0, 0, 0).bytes);
}

#[test]
fn a_witness_keeps_to_its_limits() {
    let mut store = Store::new();
    let tree = store.build(&[0x82, 1, 2], None).unwrap();
    let (root, proof) = (store.digest(tree), store.prove(tree, &[layout::number(1)], true).unwrap());
    // The list, its inner node, a stub and the value
    for (bytes, nodes, ok) in [(proof.len(), 4, true), (proof.len() - 1, 4, false), (proof.len(), 3, false)] {
        assert_eq!(store.open_witness(&root, &proof, Limits { bytes, nodes }).is_ok(), ok);
    }
}

#[test]
fn what_is_too_deep_is_refused_for_that() {
    let mut store = Store::new();
    let mut why = |witness: Vec<u8>| store.open_witness(&EMPTY, &witness, WIDE).unwrap_err();
    let count = 1u64.to_le_bytes();
    let nested = |n: usize| [vec![0], [&[4][..], &count].concat().repeat(n)].concat();
    assert_eq!(why(nested(257)), Error::Witness("it is nested too deep"));
    assert_eq!(why(nested(256)), Error::Witness("it ends too early"));
    let chain = |n: usize| [&[0, 3][..], &count, &vec![9; n]].concat();
    assert_eq!(why(chain(257)), Error::Witness("a map is too deep"));
    assert_eq!(why(chain(256)), Error::Witness("it ends too early"));
}

#[test]
fn a_map_has_its_keys_in_order_and_once() {
    let mut store = Store::new();
    assert!(store.build(&[0xa2, 0x61, b'a', 1, 0x61, b'b', 2], None).is_ok());
    assert!(store.build(&[0xa2, 0x61, b'b', 1, 0x61, b'a', 2], None).is_err());
    assert!(store.build(&[0xa2, 0x61, b'a', 1, 0x61, b'a', 2], None).is_err());
    assert!(store.build(&[0xa2, 0x62, b'a', b'a', 1, 0x61, b'b', 2], None).is_err());
}

#[test]
fn keys_cover_an_edit_or_not() {
    let v = vectors();
    let key = state_key(&v);
    let mut store = Store::new();
    let mine = StateKeys::new(&[key]).unwrap();
    let c = &v["covered"];
    let (private, public) = (store.build(&hex(&c["state"]), Some(&key)).unwrap(), store.build(&hex(&c["state"]), None).unwrap());
    assert_eq!((store.digest(private), store.digest(public)), (digest(&c["root"]), digest(&c["publicRoot"])));
    for case in list(&c["cases"]) {
        let (why, edits) = (&case["why"], &case["edits"]);
        let made = with_edits(edits, |e| store.keys_of_edit(private, e, &mine)).unwrap();
        assert_eq!(made.bytes(), hex(&case["by"][0]["keys"]), "{why}");
        for (tree, witness, by) in [(private, &case["witness"], list(&case["by"]).clone()), (public, &case["public"]["witness"], vec![])] {
            store.start_recording();
            with_edits(edits, |e| store.covered(tree, e, None)).unwrap();
            let witness = hex(witness);
            assert_eq!(store.recorded(tree, true).unwrap(), witness, "{why}");
            let part = store.open_witness(&store.digest(tree), &witness, WIDE).unwrap();
            for b in &by {
                let keys = Has::of(b);
                for tree in [tree, part] {
                    let covered = with_edits(edits, |e| store.covered(tree, e, keys.keys())).unwrap();
                    assert_eq!(covered, b["covered"], "{why}: {}", b["why"]);
                }
                let done = with_edits(edits, |e| store.edit(tree, e, keys.keys()));
                assert_eq!(done.is_ok(), b["covered"] == true && case["refused"] == false, "{why}: {}", b["why"]);
            }
            if by.is_empty() {
                let all = Has::of(&case["by"][0]);
                assert_eq!(with_edits(edits, |e| store.covered(part, e, None)).unwrap(), case["public"]["without"], "{why}");
                assert_eq!(with_edits(edits, |e| store.covered(part, e, all.keys())).unwrap(), case["public"]["with"], "{why}");
            }
        }
    }
    let part = store.open_witness(&digest(&c["root"]), &hex(&c["closed"]["witness"]), WIDE).unwrap();
    for b in list(&c["closed"]["by"]) {
        assert_eq!(b["covered"], "missing");
        assert!(matches!(with_edits(&c["closed"]["edits"], |e| store.covered(part, e, Has::of(b).keys())), Err(Error::Missing(_))));
    }
    let closed = store.open_witness(&digest(&c["root"]), &[&[1, 0][..], &hex(&c["root"])].concat(), WIDE).unwrap();
    for case in list(&v["contradictions"]) {
        for tree in [private, closed] {
            assert!(matches!(with_edits(&case["edits"], |e| store.edit(tree, e, Some(Keys::State(&mine)))), Err(Error::Edit(_))), "{}", case["why"]);
            assert!(matches!(with_edits(&case["edits"], |e| store.covered(tree, e, None)), Err(Error::Edit(_))), "{}", case["why"]);
            assert!(matches!(with_edits(&case["edits"], |e| store.keys_of_edit(tree, e, &mine)), Err(Error::Edit(_))), "{}", case["why"]);
        }
    }
    for case in list(&v["otherKeys"]) {
        let keys = Has::of(case);
        let covers = case["covered"] == true;
        assert_eq!(with_edits(&case["edits"], |e| store.covered(private, e, keys.keys())), Ok(covers), "{}", case["why"]);
        let after = with_edits(&case["edits"], |e| store.edit(private, e, keys.keys()));
        if covers { assert_eq!(store.digest(after.unwrap()), digest(&case["after"]), "{}", case["why"]) } else { assert!(matches!(after, Err(Error::Edit(_))), "{}", case["why"]) }
    }
    let tree = store.build(&hex(&v["randomEdits"]["state"]), Some(&key)).unwrap();
    for case in list(&v["randomEdits"]["cases"]) {
        let keys = with_edits(&case["edits"], |e| store.keys_of_edit(tree, e, &mine)).unwrap();
        assert_eq!((keys.bytes(), keys.hash()), (hex(&case["keys"]), digest(&case["keysHash"])), "{}", case["edits"]);
        assert_eq!(with_edits(&case["edits"], |e| store.covered(tree, e, Some(Keys::Edit(&keys)))), Ok(true));
        let done = with_edits(&case["edits"], |e| store.edit(tree, e, Some(Keys::Edit(&keys)))).map(|t| store.digest(t)).ok();
        assert_eq!(done, case.get("after").map(digest), "{}", case["edits"]);
    }
}

#[test]
fn a_state_keeps_the_key_each_place_was_written_with() {
    let v = vectors();
    let mut store = Store::new();
    for w in list(&v["written"]) {
        let tree = written(&mut store, w);
        let keys = state_keys(&v, w);
        for p in list(&w["places"]) {
            let at = path(&p["path"]);
            assert_eq!(store.written_with(tree, &at, &keys), Ok(p["with"].as_u64().unwrap() as usize), "{}", p["path"]);
            let here: Vec<Key> = store.keys_at(tree, &at, &keys).unwrap().iter().copied().collect();
            let want: Vec<Key> = list(&p["keys"]).iter().map(|k| Key { secret: digest(&k["secret"]), inside: digest(&k["inside"]) }).collect();
            assert_eq!(here, want, "{}", p["path"]);
        }
        for h in list(&w["holds"]) {
            let part = store.open_witness(&store.digest(tree), &hex(&h["witness"]), WIDE).unwrap();
            for tree in [tree, part] { assert_eq!(store.holds(tree, &path(&h["path"]), &hex(&h["value"])), Ok(h["holds"] == true), "{}", h["path"]) }
            store.release(part);
        }
        for c in list(&w["edits"]) {
            let some = with_edits(&c["edits"], |e| store.keys_of_edit(tree, e, &keys)).unwrap();
            assert_eq!((some.bytes(), some.hash()), (hex(&c["keys"]), digest(&c["keysHash"])), "{}", c["why"]);
            store.start_recording();
            let after = with_edits(&c["edits"], |e| store.edit(tree, e, Some(Keys::State(&keys)))).unwrap();
            assert_eq!(store.recorded(tree, true).unwrap(), hex(&c["witness"]), "{}", c["why"]);
            assert_eq!(store.digest(after), digest(&c["after"]), "{}", c["why"]);
            let part = store.open_witness(&store.digest(tree), &hex(&c["witness"]), WIDE).unwrap();
            for b in list(&c["by"]) {
                let has = Has::of(b);
                assert_eq!(with_edits(&c["edits"], |e| store.covered(part, e, has.keys())), Ok(b["covered"] == true), "{}: {}", c["why"], b["why"]);
                let done = with_edits(&c["edits"], |e| store.edit(part, e, has.keys())).map(|t| store.digest(t));
                match (b.get("after"), b.get("lacks")) {
                    (Some(after), _) => assert_eq!(done, Ok(digest(after)), "{}: {}", c["why"], b["why"]),
                    (_, Some(place)) => assert_eq!(done, Err(Error::Key(digest(place))), "{}: {}", c["why"], b["why"]),
                    _ => assert!(matches!(done, Err(Error::Edit(_))), "{}: {}", c["why"], b["why"]),
                }
            }
        }
    }
}

#[test]
fn neighbours_need_leave_where_the_vectors_say() {
    let v = vectors();
    let keys = StateKeys::new(&[state_key(&v)]).unwrap();
    let mut store = Store::new();
    for c in list(&v["neighbours"]) {
        let tree = store.build(&hex(&c["state"]), Some(&state_key(&v))).unwrap();
        store.start_recording();
        match c.get("path") {
            Some(p) => { store.get(tree, &path(p)).unwrap(); }
            None => { with_edits(&c["edits"], |e| store.edit(tree, e, Some(Keys::State(&keys)))).unwrap(); }
        }
        assert_eq!(store.recorded(tree, false) == Err(Error::Neighbour), c["neighbours"] == true, "{}", c["why"]);
    }
}
