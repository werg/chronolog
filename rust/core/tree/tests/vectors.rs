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
const WIDE: Limits = Limits { bytes: 1 << 24, nodes: 1 << 20 };

#[test]
fn keys_places_and_nodes() {
    let v = vectors();
    assert_eq!(v["format"], FORMAT);
    let uses = [
        ("key", "key", keys::KEY), ("mapInner", "map-inner", keys::MAP_INNER), ("mapLeaf", "map-leaf", keys::MAP_LEAF), ("listInner", "list-inner", keys::LIST_INNER),
        ("top", "top", keys::TOP), ("value", "value", keys::VALUE), ("saltedValue", "salted-value", keys::SALTED_VALUE), ("piece", "piece", keys::PIECE),
        ("saltedPiece", "salted-piece", keys::SALTED_PIECE), ("record", "record", keys::RECORD), ("secret", "secret", keys::SECRET),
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
        let salt = hex(&t["salt"]).try_into().unwrap();
        assert_eq!(layout::top(&digest(&t["root"]), kind, t["count"].as_u64().unwrap(), None), digest(&t["digest"]));
        assert_eq!(layout::top(&digest(&t["root"]), kind, t["count"].as_u64().unwrap(), Some(&salt)), digest(&t["salted"]));
    }
    for l in list(&v["lists"]) {
        let items: Vec<Digest> = list(&l["items"]).iter().map(digest).collect();
        assert_eq!(DenseList::new(items.clone()).root(), digest(&l["root"]));
        assert_eq!(layout::list_root(items), digest(&l["root"]));
    }
    for r in list(&v["records"]) {
        assert_eq!(record(&hex(&r["bytes"]).try_into().unwrap()), digest(&r["digest"]));
    }
}

#[test]
fn states_changes_and_refusals() {
    let v = vectors();
    let salted = Salted::root(&hex(&v["stateKey"]).try_into().unwrap());
    let mut store = Store::new();
    let states = list(&v["states"]);
    for s in states {
        let state = hex(&s["state"]);
        for (salts, name) in [(None, "digest"), (Some(&salted), "salted")] {
            let tree = store.build(&state, salts).unwrap();
            assert_eq!(store.digest(tree), digest(&s[name]), "{}", s["state"]);
            store.release(tree);
        }
    }
    // Any state from any other, and nothing is left behind
    for a in states {
        for b in states {
            let (old, new) = (hex(&a["state"]), hex(&b["state"]));
            let tree = store.build(&old, Some(&salted)).unwrap();
            let next = store.update(tree, &old, &new, Some(&salted)).unwrap();
            assert_eq!(store.digest(next), digest(&b["salted"]));
            store.release(tree);
            store.release(next);
            assert_eq!(store.nodes(), 0);
        }
    }
    let sample = hex(&states.last().unwrap()["state"]);
    for p in list(&v["proofs"]) {
        let (root, proof, path) = (digest(&p["root"]), hex(&p["proof"]), path(&p["path"]));
        // The same bytes from here
        let salts = (proof[0] == 1).then_some(&salted);
        let tree = store.build(&sample, salts).unwrap();
        assert_eq!(store.prove(tree, &path, salts).unwrap(), proof, "{}", p["path"]);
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
        let path = path(&r["path"]);
        let refused = match store.open_witness(&digest(&r["root"]), &hex(&r["proof"]), WIDE) {
            Ok(tree) => {
                let missing = matches!(store.get(tree, &path), Err(Error::Missing(_)));
                store.release(tree);
                missing
            }
            Err(e) => matches!(e, Error::Witness(_)),
        };
        assert!(refused, "{}", r["why"]);
    }
    for c in list(&v["changes"]) {
        let salts = (c["salted"] == true).then_some(&salted);
        let paths: Vec<_> = list(&c["edits"]).iter().map(|e| path(&e["path"])).collect();
        let values: Vec<_> = list(&c["edits"]).iter().map(|e| e.get("state").map(hex)).collect();
        let edits: Vec<Edit> = paths.iter().zip(&values).map(|(path, v)| Edit { path, what: v.as_ref().map_or(What::Gone, |v| What::Value(v)) }).collect();
        let whole = store.build(&sample, salts).unwrap();
        store.start_recording();
        let next = store.edit(whole, &edits, salts).unwrap();
        assert_eq!(store.recorded(whole, salts), hex(&c["witness"]));
        assert_eq!(store.digest(next), digest(&c["after"]));
        let part = store.open_witness(&digest(&c["root"]), &hex(&c["witness"]), WIDE).unwrap();
        let after = store.edit(part, &edits, salts).unwrap();
        assert_eq!(store.digest(after), digest(&c["after"]));
        for id in [whole, next, part, after] {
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
fn a_dense_list_traces_every_change() {
    let mut dice = Dice(7);
    for _ in 0..200 {
        let count = dice.roll(40);
        let item = |n: u64| layout::value(&[0x18, 24 + (n % 200) as u8], None);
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
