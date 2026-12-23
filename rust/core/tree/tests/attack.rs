//! Whole tree, witness and a model of its own against each other, over many small random states. `TREE_ROUNDS` and `TREE_SEED` make it run longer or
//! elsewhere.
mod common;
use chronolog_tree::{Answer, EditKey, EditKeys, Error, Id, Keys, Kind, Limits, StateKeys, Store};
use common::*;

const WIDE: Limits = Limits { bytes: 1 << 24, nodes: 1 << 20 };
fn rounds(some: u64) -> std::ops::Range<u64> {
    let of = |name: &str| std::env::var(name).ok().map(|s| s.parse::<u64>().unwrap());
    let seed = of("TREE_SEED").unwrap_or(1) << 32;
    seed..seed + some * of("TREE_ROUNDS").unwrap_or(1)
}

/// What a read gives, in a form that the model can give too.
#[derive(Debug, PartialEq, Clone)]
enum Seen { Nothing, Value(D, Vec<u8>), Record(D, [u8; 64]), Container(D, Kind, u64), Missing, Refused(Error) }
fn read(store: &mut Store, tree: Id, path: &[Step]) -> Seen {
    match store.get(tree, path) {
        Ok(Answer::Nothing) => Seen::Nothing,
        Ok(Answer::Value(d, b)) => Seen::Value(d, b.to_vec()),
        Ok(Answer::Record(d, b)) => Seen::Record(d, *b),
        Ok(Answer::Container(d, k, n)) => Seen::Container(d, k, n),
        Err(Error::Missing(_)) => Seen::Missing,
        Err(e) => Seen::Refused(e),
    }
}
fn truth(v: &Val, path: &[Step], s: Option<&Hidden>) -> Seen {
    let Some(x) = v.at(path) else { return Seen::Nothing };
    let d = v.digest(path, s);
    match x {
        Val::Plain(b) => Seen::Value(d, b.clone()),
        Val::Record(b) => Seen::Record(d, *b),
        Val::Long { text, bytes } => Seen::Container(d, if *text { Kind::Text } else { Kind::Bytes }, bytes.len() as u64),
        Val::Map(m) => Seen::Container(d, Kind::Map, m.len() as u64),
        Val::List(l) => Seen::Container(d, Kind::List, l.len() as u64),
    }
}
/// Paths that are there and paths that are not: other keys beside, items past the end, steps of a wrong kind, steps below a plain value.
fn asked(r: &mut Rng, v: &Val, pool: &[Step], some: usize) -> Vec<Path> {
    let known = v.paths();
    let mut out: Vec<Path> = (0..some).map(|_| r.pick(&known).clone()).collect();
    for _ in 0..some {
        let mut p = r.pick(&known).clone();
        p.push(match v.at(&p) { Some(Val::List(l)) => num([l.len() as i64, l.len() as i64 + 1, -1, i64::MAX, i64::MIN, 1 << 32][r.below(6)]), _ => r.pick(pool).clone() });
        if r.one_in(4) { p.push(r.pick(pool).clone()); }
        out.push(p);
    }
    out
}

/// The bound that the request alone gives (docs/STATE_TREE.md, How large a proof can get).
fn bound(v: &Val, path: &[Step], read: bool) -> Limits {
    let (mut keys, mut items, mut levels) = (0, 0, 0);
    for i in 0..path.len() {
        match v.at(&path[..i]) { Some(Val::Map(_)) => keys += 1, Some(Val::List(l)) => { items += 1; levels += depth(l.len() as u64) } _ => break }
    }
    // A path that asks for something inside a plain value ends in that value
    let end = (0..=path.len()).rev().find_map(|i| v.at(&path[..i]));
    let value = match end { Some(Val::Plain(b)) if read => b.len(), _ => 0 };
    Limits::of(1, keys, items, levels, value)
}

/// The step made again from the witness and the keys of this one edit, by somebody who has no others. Without one of the keys there is none.
fn a_judge_makes_the_same(r: &mut Rng, store: &mut Store, (tree, keys): (Id, &StateKeys), edits: &[Change], (root, witness): (&D, &[u8]), after: &D) {
    let keys = with_edits(edits, |e| store.keys_of_edit(tree, e, keys)).unwrap();
    assert_eq!(EditKeys::read(&keys.bytes()).as_ref(), Ok(&keys));
    let mut judge = Store::new();
    let part = judge.open_witness(root, witness, WIDE).unwrap();
    let made = with_edits(edits, |e| judge.edit(part, e, Some(Keys::Edit(&keys)))).unwrap();
    assert_eq!(judge.digest(made), *after);
    let mut all: Vec<_> = keys.iter().cloned().collect();
    if all.is_empty() { return; }
    let gone = all.remove(r.below(all.len()));
    let less = EditKeys::new(all.clone()).unwrap();
    assert!(matches!(with_edits(edits, |e| judge.edit(part, e, Some(Keys::Edit(&less)))), Err(Error::Edit(_))), "without the key of {:?}", gone.0);
    // A wrong one is noticed where the edit goes through and it should have made the salt there, and nowhere else
    let through = edits.iter().any(|e| e.0.len() > gone.0.len() && e.0.starts_with(&gone.0)) || gone.0.is_empty();
    assert!(gone.1.old.is_none() || through);
    let mut wrong = gone.clone();
    let noticed = match (&mut wrong.1, r.below(3)) {
        (EditKey { inside: Some(inside), .. }, 0) => { inside[r.below(32)] ^= 1; false }
        (EditKey { old: Some(old), .. }, 1) => { old[r.below(32)] ^= 1; true }
        (key, _) => { key.secret[r.below(32)] ^= 1; through && key.old.is_none() }
    };
    all.push(wrong);
    match with_edits(edits, |e| judge.edit(part, e, Some(Keys::Edit(&EditKeys::new(all).unwrap())))) {
        Ok(made) => { assert!(!noticed); assert_ne!(judge.digest(made), *after) }
        Err(e) => { assert!(noticed && matches!(e, Error::Edit(_)), "{e:?}") }
    }
}

/// A private state whose places were written under up to `most` keys, and the model of it.
fn written(r: &mut Rng, pool: &[Step], store: &mut Store, seed: u64, size: usize, most: usize) -> (Id, Val, Hidden) {
    let mut now = state(r, pool, size);
    let mut hidden = Hidden::new(&[seed as u8; 32], &now);
    let mut tree = store.build(&now.cbor(), Some(&hidden.keys[0].theirs())).unwrap();
    for n in 0..r.below(most) {
        hidden.keys.push(Place::root(&[seed as u8 ^ 0x55, n as u8 + 1].repeat(16).try_into().unwrap()));
        let edits = changes(r, &now, pool, 3);
        let Some(after) = apply(&now, &edits) else { continue };
        let next = with_edits(&edits, |e| store.edit(tree, e, Some(Keys::State(&hidden.theirs())))).unwrap();
        store.release(tree);
        (tree, now, hidden) = (next, after, hidden.after(&edits));
    }
    (tree, now, hidden)
}

/// A public state may have records, which come only by edits.
fn public_of(store: &mut Store, v: &Val) -> Id {
    fn bare(v: &Val, path: &mut Path, records: &mut Vec<Change>) -> Val {
        match v {
            Val::Record(_) => { records.push((path.clone(), Do::Set(v.clone()))); Val::Plain(vec![0]) }
            Val::Map(m) => Val::Map(m.iter().map(|(k, v)| { path.push(k.clone()); let b = bare(v, path, records); path.pop(); (k.clone(), b) }).collect()),
            Val::List(l) => Val::List(l.iter().enumerate().map(|(i, v)| { path.push(num(i as i64)); let b = bare(v, path, records); path.pop(); b }).collect()),
            _ => v.clone(),
        }
    }
    let mut records = vec![];
    let plain = bare(v, &mut vec![], &mut records);
    let tree = store.build(&plain.cbor(), None).unwrap();
    let whole = with_edits(&records, |e| store.edit(tree, e, None)).unwrap();
    if !records.is_empty() { store.release(tree); }
    whole
}

/// A judge must be able to tell a bad step from keys that do not fit: with keys that cover it, a private edit is refused just when the public one is, and with
/// others always. The witness of the edit is enough to tell, also when the edit is refused.
#[test]
fn a_covered_edit_is_never_refused_for_its_keys() {
    let pool = pool();
    let mut count = [0usize; 4];
    let mut lacking = 0;
    for seed in rounds(4000) {
        let mut r = Rng::new(seed);
        let mut store = Store::new();
        let most = 1 + r.below(30);
        let (private, now, hidden) = written(&mut r, &pool, &mut store, seed, most, 5);
        let keys = hidden.theirs();
        // The model has records only where an edit put them, so the public state is made in two steps
        let public = public_of(&mut store, &now);
        let mut edits = changes(&mut r, &now, &pool, 4);
        // Through whatever comes, and past it
        if r.one_in(3) && !edits.is_empty() {
            let i = r.below(edits.len());
            for _ in 0..1 + r.below(2) { let step = pool[r.below(pool.len())].clone(); edits[i].0.push(step); }
        }
        let fine = with_edits(&edits, |e| store.edit(public, e, None)).is_ok();
        // One in or at the place of another makes no sense in any state, and nothing is looked at
        if (0..edits.len()).any(|i| (0..edits.len()).any(|j| i != j && edits[j].0.starts_with(&edits[i].0))) {
            assert!(!fine);
            assert!(matches!(with_edits(&edits, |e| store.keys_of_edit(private, e, &keys)), Err(Error::Edit(_))));
            assert!(matches!(with_edits(&edits, |e| store.covered(private, e, None)), Err(Error::Edit(_))));
            continue;
        }
        let made = with_edits(&edits, |e| store.keys_of_edit(private, e, &keys)).unwrap();
        store.start_recording();
        let right = with_edits(&edits, |e| store.edit(private, e, Some(Keys::Edit(&made))));
        let witness = store.recorded(private, true).unwrap();
        assert_eq!(right.is_ok(), fine, "seed {seed}: {right:?}");
        assert_eq!(with_edits(&edits, |e| store.covered(private, e, Some(Keys::Edit(&made)))), Ok(true), "seed {seed}: {edits:?}");
        let mut judge = Store::new();
        let part = judge.open_witness(&store.digest(private), &witness, WIDE).unwrap();
        // Whoever has all keys of the state gets the same, and is refused for the edit alone
        assert_eq!(with_edits(&edits, |e| store.covered(private, e, Some(Keys::State(&keys)))), Ok(true), "seed {seed}: {edits:?}");
        let all = with_edits(&edits, |e| store.edit(private, e, Some(Keys::State(&keys))));
        assert_eq!(all.map(|t| store.digest(t)).ok(), right.map(|t| store.digest(t)).ok(), "seed {seed}: {edits:?}");
        assert_eq!(all.is_ok(), fine);
        // Whoever lacks one that is needed learns just that, and nothing against the edit
        if hidden.keys.len() > 1 {
            let mut fewer: Vec<_> = keys.iter().copied().collect();
            fewer.remove(r.below(fewer.len() - 1));
            let fewer = StateKeys::new(&fewer).unwrap();
            let covered = with_edits(&edits, |e| store.covered(private, e, Some(Keys::State(&fewer)))).unwrap();
            match with_edits(&edits, |e| store.edit(private, e, Some(Keys::State(&fewer)))) {
                Ok(t) => assert!(covered && Some(store.digest(t)) == all.map(|t| store.digest(t)).ok()),
                Err(Error::Key(_)) => { assert!(!covered); lacking += 1 }
                Err(e) => assert!(!fine, "seed {seed}: {e:?}"),
            }
            let made_so = with_edits(&edits, |e| store.keys_of_edit(private, e, &fewer));
            assert!(if covered { made_so == Ok(made.clone()) } else { matches!(made_so, Err(Error::Key(_))) }, "seed {seed}: {made_so:?}");
        }
        for _ in 0..4 {
            let mut all: Vec<_> = made.iter().cloned().collect();
            for _ in 0..r.below(3) {
                if all.is_empty() { break }
                let i = r.below(all.len());
                match r.below(5) {
                    0 => { all.remove(i); }
                    1 => all[i].1.secret[r.below(32)] ^= 1,
                    2 => all[i].1.inside = None,
                    3 => all[i].1.old = None,
                    _ => if let Some(old) = &mut all[i].1.old { old[r.below(32)] ^= 1 },
                }
            }
            let enough = all.clone();
            // Keys that nobody needs do no harm, whatever they are
            for path in now.paths().into_iter().chain(edits.iter().map(|e| e.0.clone())) {
                if r.one_in(4) && made.iter().all(|k| k.0 != path) && all.iter().all(|k| k.0 != path) {
                    all.push((path, EditKey { secret: [r.next() as u8; 32], inside: r.one_in(2).then_some([3; 32]), old: r.one_in(2).then_some([4; 32]) }));
                }
            }
            let (some, enough) = (EditKeys::new(all).unwrap(), EditKeys::new(enough).unwrap());
            let (some, enough) = (Keys::Edit(&some), Keys::Edit(&enough));
            let covered = with_edits(&edits, |e| store.covered(private, e, Some(some))).unwrap();
            assert_eq!(with_edits(&edits, |e| judge.covered(part, e, Some(some))), Ok(covered), "seed {seed}: {edits:?}");
            let done = with_edits(&edits, |e| store.edit(private, e, Some(some)));
            let without = with_edits(&edits, |e| store.edit(private, e, Some(enough)));
            assert_eq!(done.map(|t| store.digest(t)), without.map(|t| store.digest(t)), "seed {seed}");
            assert!(matches!(done, Ok(_) | Err(Error::Edit(_) | Error::Value(_))), "seed {seed}: {done:?}");
            assert_eq!(done.is_ok(), covered && fine, "seed {seed}: {done:?} {edits:?}");
            count[covered as usize * 2 + fine as usize] += 1;
        }
        assert_eq!(with_edits(&edits, |e| store.covered(private, e, None)), Ok(edits.is_empty()));
        assert_eq!(with_edits(&edits, |e| store.covered(public, e, Some(Keys::Edit(&made)))), Ok(edits.is_empty()));
        assert_eq!(with_edits(&edits, |e| store.covered(public, e, None)), Ok(true));
    }
    eprintln!("not covered and refused {}, not covered {}, covered and refused {}, made {}, a state key lacking {lacking}", count[0], count[1], count[2], count[3]);
    assert!(lacking > 0 && count.iter().all(|c| *c > 0));
}

#[test]
fn whole_witness_and_model_agree() {
    let pool = pool();
    let mut count = [0usize; 8];
    for seed in rounds(3000) {
        let mut r = Rng::new(seed);
        let private = r.one_in(3);
        let most = if r.one_in(50) { 400 } else { 1 + r.below(40) };
        let mut now = state(&mut r, &pool, most);
        let mut store = Store::new();
        let mut salts = private.then(|| Hidden::new(&[seed as u8; 32], &now));
        let mut tree = store.build(&now.cbor(), salts.as_ref().map(|s| s.keys[0].theirs()).as_ref()).unwrap();
        // A second store that has only what witnesses showed, and goes on from there
        let mut few = Store::new();
        for turn in 0..4u8 {
            let root = now.digest(&[], salts.as_ref());
            assert_eq!(store.digest(tree), root, "seed {seed}");
            // What was written so far stays under the keys it has
            if let Some(s) = salts.as_mut().filter(|_| r.one_in(2)) { s.keys.push(Place::root(&[seed as u8 ^ 0x55, turn + 1].repeat(16).try_into().unwrap())) }
            let theirs = salts.as_ref().map(Hidden::theirs);
            let keys = theirs.as_ref().map(Keys::State);
            let edits = changes(&mut r, &now, &pool, 5);
            let after = apply(&now, &edits);
            let salted = salts.as_ref().map(|s| s.after(&edits));
            let nodes = store.nodes();
            store.start_recording();
            let next = with_edits(&edits, |e| store.edit(tree, e, keys));
            let witness = store.recorded(tree, true).unwrap();
            assert_eq!(next.is_ok(), after.is_some(), "seed {seed}: {next:?} {edits:?}");
            let part = few.open_witness(&root, &witness, WIDE).unwrap();
            let again = with_edits(&edits, |e| few.edit(part, e, keys));
            match (&next, &after) {
                (Ok(next), Some(after)) => {
                    count[0] += 1;
                    assert_eq!(store.digest(*next), after.digest(&[], salted.as_ref()), "seed {seed}");
                    assert_eq!(few.digest(again.unwrap()), after.digest(&[], salted.as_ref()), "seed {seed}");
                    if let Some(keys) = &theirs { a_judge_makes_the_same(&mut r, &mut store, (tree, keys), &edits, (&root, &witness), &after.digest(&[], salted.as_ref())); }
                    if edits.len() == 1 {
                        count[1] += 1;
                        let limits = bound(&now, &edits[0].0, false);
                        assert!(few.open_witness(&root, &witness, limits).is_ok(), "seed {seed}: {} bytes, {limits:?} {edits:?}", witness.len());
                    }
                }
                _ => {
                    count[2] += 1;
                    assert!(matches!(next, Err(Error::Edit(_))), "seed {seed}: {next:?}");
                    assert_eq!(again, next, "seed {seed}");
                    assert_eq!((store.nodes(), store.digest(tree)), (nodes, root));
                }
            }
            // Fewer nodes: some reads recorded, and then other edits and reads
            let paths = asked(&mut r, &now, &pool, 4);
            store.start_recording();
            let shown = r.below(4);
            for p in &paths[..shown] { assert_eq!(read(&mut store, tree, p), truth(&now, p, salts.as_ref())); }
            let other = changes(&mut r, &now, &pool, 2);
            if r.one_in(2) { if let Ok(t) = with_edits(&other, |e| store.edit(tree, e, keys)) { store.release(t) } }
            let witness = store.recorded(tree, true).unwrap();
            let part = few.open_witness(&root, &witness, WIDE).unwrap();
            for (i, p) in paths.iter().enumerate() {
                let got = read(&mut few, part, p);
                let want = truth(&now, p, salts.as_ref());
                assert!(got == want || got == Seen::Missing && i >= shown, "seed {seed}: {got:?} for {want:?} at {p:?}");
                count[if got == Seen::Missing { 3 } else { 4 }] += 1;
                let proof = store.prove(tree, p, true).unwrap();
                let limits = bound(&now, p, true);
                let one = few.open_witness(&root, &proof, limits).unwrap_or_else(|e| panic!("seed {seed}: {e:?}, {} bytes, {limits:?} {p:?} {:?}", proof.len(), Parse::whole(&proof)));
                assert_eq!(read(&mut few, one, p), want, "seed {seed}");
                few.release(one);
            }
            let mut there = (part, now.clone(), salts.clone());
            for _ in 0..3 {
                let edits = if r.one_in(3) { other.clone() } else { changes(&mut r, &there.1, &pool, 3) };
                let after = apply(&there.1, &edits);
                match with_edits(&edits, |e| few.edit(there.0, e, keys)) {
                    Ok(t) => {
                        count[5] += 1;
                        let after = after.unwrap_or_else(|| panic!("seed {seed}: accepted {edits:?}"));
                        let salted = there.2.map(|s| s.after(&edits));
                        assert_eq!(few.digest(t), after.digest(&[], salted.as_ref()), "seed {seed}: {edits:?}");
                        there = (t, after, salted);
                    }
                    Err(Error::Missing(_)) => count[6] += 1,
                    Err(Error::Edit(_)) => { count[7] += 1; assert!(after.is_none(), "seed {seed}: refused {edits:?}") }
                    Err(e) => panic!("seed {seed}: {e:?}"),
                }
            }
            if let (Ok(next), Some(after)) = (next, after) {
                store.release(tree);
                tree = next;
                now = after;
                salts = salted;
            }
        }
        store.release(tree);
        assert_eq!(store.nodes(), 0, "seed {seed}");
    }
    println!("edits {}, single ones within their bound {}, refused {}, reads missing {}, true {}, edits on few nodes made {}, missing {}, refused {}", count[0], count[1], count[2], count[3], count[4], count[5], count[6], count[7]);
}

#[test]
fn a_bent_witness_never_tells_a_lie() {
    let pool = pool();
    let mut count = [0usize; 6];
    for seed in rounds(3000) {
        let mut r = Rng::new(seed ^ 0xbe47);
        let most = r.below(41);
        let mut store = Store::new();
        let (tree, now, salts) = if r.one_in(3) {
            let (tree, now, hidden) = written(&mut r, &pool, &mut store, seed, most, 4);
            (tree, now, Some(hidden))
        } else {
            let mut now = state(&mut r, &pool, most);
            let mut tree = store.build(&now.cbor(), None).unwrap();
            // Records come only by edits
            let edits = changes(&mut r, &now, &pool, 4);
            if let Some(after) = apply(&now, &edits) { tree = with_edits(&edits, |e| store.edit(tree, e, None)).unwrap(); now = after; }
            (tree, now, None)
        };
        let theirs = salts.as_ref().map(Hidden::theirs);
        let keys = theirs.as_ref().map(Keys::State);
        let root = store.digest(tree);
        assert_eq!(root, now.digest(&[], salts.as_ref()));
        let paths = asked(&mut r, &now, &pool, 6);
        store.start_recording();
        for p in &paths[..r.below(12)] { let _ = store.get(tree, p); }
        let witness = store.recorded(tree, true).unwrap();
        let honest = Parse::whole(&witness);
        assert_eq!((honest.digest(0), honest.bytes(salts.is_some())), (root, witness.clone()), "seed {seed}");
        let mut few = Store::new();
        for _ in 0..60 {
            let mut bent = honest.clone();
            for _ in 0..1 + r.below(3) { bend(&mut r, &mut bent); }
            let form = salts.is_some() != r.one_in(20);
            let mut bytes = bent.bytes(form);
            if r.one_in(5) { let i = r.below(bytes.len()); match r.below(3) { 0 => bytes[i] = r.next() as u8, 1 => { bytes.remove(i); } _ => bytes.insert(i, r.next() as u8) } }
            if bytes == witness { continue; }
            let nodes = few.nodes();
            match few.open_witness(&root, &bytes, WIDE) {
                Err(Error::Witness(_)) => { count[0] += 1; assert_eq!(few.nodes(), nodes) }
                Err(e) => panic!("seed {seed}: {e:?}"),
                Ok(t) => {
                    count[1] += 1;
                    for p in &paths {
                        let (got, want) = (read(&mut few, t, p), truth(&now, p, salts.as_ref()));
                        assert!(got == want || got == Seen::Missing, "seed {seed}: {got:?} for {want:?} at {p:?} by {bent:?}");
                        count[if got == Seen::Missing { 2 } else { 3 }] += 1;
                    }
                    let edits = changes(&mut r, &now, &pool, 2);
                    match with_edits(&edits, |e| few.edit(t, e, keys)) {
                        Ok(t) => { count[4] += 1; assert_eq!(Some(few.digest(t)), apply(&now, &edits).map(|v| v.digest(&[], salts.as_ref().map(|s| s.after(&edits)).as_ref())), "seed {seed}") }
                        Err(Error::Missing(_)) => {}
                        Err(e) => assert!(apply(&now, &edits).is_none(), "seed {seed}: {e:?} for {edits:?}"),
                    }
                }
            }
            // The same bytes under the root they make themselves, as a log with dishonest signers would have it: nothing to compare with, but no crash
            let own = bent.digest(0);
            if let Ok(t) = few.open_witness(&own, &bytes, WIDE) {
                count[5] += 1;
                for p in &paths { read(&mut few, t, p); }
                for _ in 0..3 { let edits = changes(&mut r, &now, &pool, 3); let _ = with_edits(&edits, |e| few.edit(t, e, keys)); }
                assert_eq!(few.digest(t), own);
            }
        }
    }
    println!("refused {}, opened {}, reads missing {}, true {}, edits made {}, opened under a dishonest root {}", count[0], count[1], count[2], count[3], count[4], count[5]);
}

/// How steps are cut into batches, and batches into edits, must not show in the root: docs/STATE_TREE.md §8.6. And who holds a whole place needs no key to say so.
#[test]
fn several_steps_as_one_edit_give_the_same_root() {
    let pool = pool();
    let mut count = [0usize; 4];
    for seed in rounds(4000) {
        let mut r = Rng::new(seed ^ 0xba7c);
        let mut store = Store::new();
        let most = 1 + r.below(12);
        let (tree, before, mut hidden) = written(&mut r, &pool, &mut store, seed, most, 4);
        if r.one_in(2) { hidden.keys.push(Place::root(&[0xee; 32])); }
        let theirs = hidden.theirs();
        let keys = Some(Keys::State(&theirs));
        let (mut at, mut now) = (tree, before.clone());
        let mut touched: Vec<Path> = vec![];
        for _ in 0..1 + r.below(5) {
            let mut edits = changes(&mut r, &now, &pool, 2);
            // Often back to what was there, or away again
            if r.one_in(3) && !touched.is_empty() {
                let path = r.pick(&touched).clone();
                edits = vec![(path.clone(), before.at(&path).map_or(Do::Gone, |v| Do::Set(v.clone())))];
                if has_record(&edits) { continue }
            }
            let Some(after) = apply(&now, &edits) else { continue };
            at = with_edits(&edits, |e| store.edit(at, e, keys)).unwrap();
            hidden = hidden.after(&edits);
            now = after;
            for (path, _) in edits {
                if touched.iter().any(|t| path.starts_with(t)) { continue }
                touched.retain(|t| !t.starts_with(&path));
                touched.push(path);
            }
        }
        assert_eq!(store.digest(at), now.digest(&[], Some(&hidden)), "seed {seed}");
        let one: Vec<Change> = touched.iter().map(|t| (t.clone(), now.at(t).map_or(Do::Gone, |v| Do::Set(v.clone())))).collect();
        if one.is_empty() { continue }
        count[3] += (now == before) as usize;
        // The two cases that one edit cannot say
        let list_end = |t: &Path| matches!(before.at(&t[..t.len().max(1) - 1]), Some(Val::List(l)) if index(t.last().unwrap()).is_some_and(|i| i >= l.len() as u64)) && now.at(t).is_none();
        if has_record(&one) { count[0] += 1; continue }
        let made = with_edits(&one, |e| store.edit(tree, e, keys));
        if touched.iter().any(list_end) { count[1] += 1; assert!(matches!(made, Err(Error::Edit(_)))); continue }
        count[2] += 1;
        assert_eq!(store.digest(made.unwrap()), store.digest(at), "seed {seed}: {one:?}");
    }
    println!("a record inside {}, a list that grew and shrank {}, made as one {}, back to what it was {}", count[0], count[1], count[2], count[3]);
    assert!(count.iter().all(|c| *c > 0));
}
/// Whether some value to be set has a record inside, which CBOR cannot say.
fn has_record(edits: &[Change]) -> bool {
    edits.iter().any(|(_, what)| matches!(what, Do::Set(v) if v.paths().iter().any(|p| !p.is_empty() && matches!(v.at(p), Some(Val::Record(_))))))
}

#[test]
fn a_whole_place_is_checked_without_a_key() {
    let pool = pool();
    let mut count = [0usize; 3];
    for seed in rounds(3000) {
        let mut r = Rng::new(seed ^ 0x3401);
        let mut store = Store::new();
        let most = 1 + r.below(20);
        let (private, now, hidden) = written(&mut r, &pool, &mut store, seed, most, 4);
        let public = public_of(&mut store, &now);
        for path in asked(&mut r, &now, &pool, 3) {
            let there = now.at(&path);
            let other = value(&mut r, &pool, 2, 4);
            let recorded = |v: &Val| v.paths().iter().any(|p| matches!(v.at(p), Some(Val::Record(_))));
            let mut close = there.filter(|v| !recorded(v)).cloned();
            // One place in it changed
            if let Some(v) = close.as_mut().filter(|_| r.one_in(2)) { if let Some(c) = apply(v, &changes(&mut r, v, &pool, 1)).filter(|v| !recorded(v)) { *v = c } }
            for claim in [Some(other), close].into_iter().flatten() {
                let holds = there == Some(&claim);
                count[holds as usize] += 1;
                for tree in [private, public] {
                    store.start_recording();
                    assert_eq!(store.holds(tree, &path, &claim.cbor()), Ok(holds), "seed {seed}: {claim:?} for {there:?}");
                    let (root, witness) = (store.digest(tree), store.recorded(tree, true).unwrap());
                    let mut few = Store::new();
                    let part = few.open_witness(&root, &witness, WIDE).unwrap();
                    assert_eq!(few.holds(part, &path, &claim.cbor()), Ok(holds), "seed {seed}");
                    assert_eq!(few.digest(part), root);
                }
            }
            // Which key wrote the place, and the keys of the place as a state of its own
            if there.is_some() {
                count[2] += 1;
                let keys = hidden.theirs();
                assert_eq!(store.written_with(private, &path, &keys), Ok(hidden.by[&path]));
                let theirs: Vec<_> = store.keys_at(private, &path, &keys).unwrap().iter().copied().collect();
                assert_eq!(theirs, hidden.keys.iter().map(|k| now.keys_at(&path, *k).theirs()).collect::<Vec<_>>());
            } else {
                assert!(store.written_with(private, &path, &hidden.theirs()).is_err());
            }
        }
    }
    println!("not so {}, so {}, places {}", count[0], count[1], count[2]);
    assert!(count.iter().all(|c| *c > 0));
}

/// Bytes that follow the grammar and nothing else, with counts at the edges, opened under the root they make.
#[test]
fn bytes_from_a_stranger_do_not_crash_it() {
    const COUNTS: [u64; 14] = [0, 1, 2, 3, 4, 5, 4096, 4097, 1 << 31, 1 << 32, (1 << 32) + 1, (1 << 53) - 1, 1 << 53, u64::MAX];
    fn count(r: &mut Rng) -> u64 { if r.one_in(3) { *r.pick(&COUNTS) } else { r.below(12) as u64 } }
    fn node(r: &mut Rng, room: usize, s: bool) -> N {
        let salt = s.then_some([r.below(2) as u8; 32]);
        let c = count(r);
        match if room == 0 { r.below(3) } else { r.below(8) } {
            0 => N::Stub([1 + r.below(3) as u8; 32]),
            1 => N::Value(salt, if r.one_in(4) { (0..r.below(12)).map(|_| r.next() as u8).collect() } else { vec![r.below(24) as u8] }),
            2 => N::Record(salt, [r.below(2) as u8; 64]),
            3 | 4 => { let root = map(r, room - 1, s, [0; 32], 0); N::Map(if r.one_in(4) { c } else { entries(&root) + r.below(2) as u64 }, salt, Box::new(root)) }
            5 | 6 => N::List(c, salt, (c > 0).then(|| Box::new(list(r, room - 1, s, depth(c), 0, c)))),
            _ => N::Long(5 + r.below(2) as u8, c, salt, [r.below(2) as u8; 32]),
        }
    }
    fn entries(n: &N) -> u64 { match n { N::MInner(a, b) => entries(a) + entries(b), N::Nothing => 0, _ => 1 } }
    fn map(r: &mut Rng, room: usize, s: bool, mut turns: D, at: usize) -> N {
        match r.below(if at < 12 { 6 } else { 4 }) {
            0 if at == 0 || r.one_in(6) => N::Nothing,
            0 | 1 => N::Stub([1 + r.below(3) as u8; 32]),
            2 | 3 => { if at < 240 { turns[31] = r.next() as u8 }
                if r.one_in(30) { turns[0] ^= 128 }
                N::Leaf(turns, Box::new(node(r, room, s))) }
            _ => { let left = map(r, room, s, turns, at + 1); turns[at / 8] |= 0x80 >> (at % 8); N::MInner(Box::new(left), Box::new(map(r, room, s, turns, at + 1))) }
        }
    }
    fn list(r: &mut Rng, room: usize, s: bool, level: usize, start: u64, c: u64) -> N {
        if level == 0 { return node(r, room, s); }
        if r.one_in(5) { return N::Stub([1; 32]); }
        // Past 2^53 the reader stops at the count, so what follows does not matter
        let Some(half) = start.checked_add(1 << (level - 1)).filter(|_| level < 60) else { return N::Nothing };
        let side = |r: &mut Rng, start| if level > 5 && !r.one_in(2) { N::Stub([2; 32]) } else { list(r, room, s, level - 1, start, c) };
        N::LInner(Box::new(side(r, start)), (half < c).then(|| Box::new(side(r, half))))
    }
    let pool = pool();
    let (mut opened, mut edited, mut read_) = (0, 0, 0);
    for seed in rounds(60_000) {
        let mut r = Rng::new(seed ^ 0x57a6);
        let s = r.one_in(4);
        let w = node(&mut r, 4, s);
        let bytes = w.bytes(s);
        let mut store = Store::new();
        let Ok(t) = store.open_witness(&w.digest(0), &bytes, WIDE) else { assert_eq!(store.nodes(), 0); continue };
        opened += 1;
        let mine = StateKeys::new(&[Place::root(&[1; 32]).theirs()]).unwrap();
        let keys = s.then_some(Keys::State(&mine));
        // Paths that go down what is there
        fn down(r: &mut Rng, w: &N) -> Path {
            let mut path = vec![];
            let mut at = w.clone();
            'down: while let N::List(c, _, _) = at {
                let i = match r.below(5) { 0 => c.wrapping_sub(1), 1 => c, 2 => i64::MAX as u64, _ => r.next() % c.max(1) };
                path.push(num(i as i64));
                if r.one_in(2) { break }
                // Follow the item if it is shown
                let (mut n, mut level) = (match &at { N::List(_, _, Some(x)) if i < c => (**x).clone(), _ => break }, depth(c));
                while level > 0 { level -= 1; n = match n { N::LInner(a, b) => if i >> level & 1 == 1 { match b { Some(b) => *b, None => break 'down } } else { *a }, _ => break 'down } }
                at = n;
            }
            path
        }
        for _ in 0..6 {
            let mut path = down(&mut r, &w);
            if r.one_in(2) { path.push(r.pick(&pool).clone()) }
            read(&mut store, t, &path);
            read_ += 1;
            let mut edits: Vec<Change> = vec![(path.clone(), if r.one_in(2) { Do::Gone } else { Do::Set(plain(&mut r)) })];
            if r.one_in(2) { edits.push((down(&mut r, &w), if r.one_in(2) { Do::Gone } else { Do::Set(plain(&mut r)) })) }
            if with_edits(&edits, |e| store.edit(t, e, keys)).is_ok() { edited += 1 }
        }
        assert_eq!(store.digest(t), w.digest(0));
        // Random damage as well
        let mut bad = bytes.clone();
        for _ in 0..4 { let i = r.below(bad.len()); bad[i] = [0, 1, 3, 4, 7, 8, 9, 255, r.next() as u8][r.below(9)]; let _ = store.open_witness(&ZERO, &bad, WIDE); }
    }
    println!("opened {opened}, edits made {edited}, reads {read_}");
}

/// Values in CBOR from a stranger: no crash, and only the one form is taken.
#[test]
fn cbor_from_a_stranger_has_one_form() {
    let pool = pool();
    let (mut taken, mut refused) = (0, 0);
    for seed in rounds(20_000) {
        let mut r = Rng::new(seed ^ 0xcb02);
        let v = value(&mut r, &pool, 3, 5);
        let good = v.cbor();
        let mut store = Store::new();
        let root = store.build(&good, None).map(|t| store.digest(t)).unwrap();
        assert_eq!(root, v.root(None), "seed {seed}");
        for _ in 0..6 {
            let mut bad = good.clone();
            for _ in 0..1 + r.below(2) {
                let i = r.below(bad.len());
                match r.below(4) { 0 => bad[i] = r.next() as u8, 1 => bad[i] ^= 1 << r.below(8), 2 => { if bad.len() > 1 { bad.remove(i); } } _ => bad.insert(i, [0x18, 0x19, 0x1b, 0x9f, 0xff, 0xfb, 0xf9, r.next() as u8][r.below(8)]) }
            }
            if bad == good { continue; }
            match store.build(&bad, None) {
                // Other bytes are another state
                Ok(t) => { taken += 1; assert_ne!(store.digest(t), root, "seed {seed}") }
                Err(e) => { refused += 1; assert!(matches!(e, Error::Value(_))) }
            }
        }
    }
    println!("taken {taken}, refused {refused}");
}

/// A few large ones: thousands of changes at once, by the whole tree and by the witness alone.
#[test]
fn large_trees_too() {
    let pool: Vec<Step> = (0..40_000i64).map(num).collect();
    for seed in rounds(2) {
        let mut r = Rng::new(seed ^ 0x1a46e);
        for list in [false, true] {
            let mut now = if list { Val::List((0..20_000 + r.below(20_000)).map(|_| plain(&mut r)).collect()) } else { Val::Map((0..30_000).map(|_| (r.pick(&pool).clone(), plain(&mut r))).collect()) };
            let mut store = Store::new();
            let mut tree = store.build(&now.cbor(), None).unwrap();
            for round in 0..4 {
                assert_eq!(store.digest(tree), now.root(None));
                let mut edits: Vec<Change> = vec![];
                match &now {
                    Val::Map(_) => { let mut keys: Vec<_> = (0..3000).map(|_| r.pick(&pool).clone()).collect(); keys.sort(); keys.dedup(); for k in keys { edits.push((vec![k], if r.one_in(2) { Do::Gone } else { Do::Set(plain(&mut r)) })) } }
                    Val::List(l) => {
                        let n = l.len();
                        let end = if round % 2 == 0 { for i in 0..9000 { edits.push((vec![num((n + i) as i64)], Do::Set(plain(&mut r)))) } n } else { for i in 0..9000 { edits.push((vec![num((n - 1 - i) as i64)], Do::Gone)) } n - 9000 };
                        let mut at: Vec<_> = (0..2000).map(|_| r.below(end)).collect(); at.sort(); at.dedup();
                        for i in at { edits.push((vec![num(i as i64)], Do::Set(plain(&mut r)))) }
                    }
                    _ => unreachable!(),
                }
                // The model's `apply` looks at every pair, which is too slow here
                match &mut now {
                    Val::Map(m) => for (p, d) in &edits { match d { Do::Set(v) => { m.insert(p[0].clone(), v.clone()); } Do::Gone => { m.remove(&p[0]); } } },
                    Val::List(l) => {
                        let mut sorted = edits.clone();
                        sorted.sort_by_key(|e| index(&e.0[0]));
                        l.truncate(sorted.iter().find(|e| matches!(e.1, Do::Gone)).map_or(l.len(), |e| index(&e.0[0]).unwrap() as usize));
                        for (p, d) in sorted { if let Do::Set(v) = d { let i = index(&p[0]).unwrap() as usize; if i < l.len() { l[i] = v } else { l.push(v) } } }
                    }
                    _ => unreachable!(),
                }
                store.start_recording();
                let next = with_edits(&edits, |e| store.edit(tree, e, None)).unwrap();
                let witness = store.recorded(tree, true).unwrap();
                let mut few = Store::new();
                let part = few.open_witness(&store.digest(tree), &witness, WIDE).unwrap();
                let again = with_edits(&edits, |e| few.edit(part, e, None)).unwrap();
                assert_eq!((store.digest(next), few.digest(again)), (now.root(None), now.root(None)));
                store.release(tree);
                tree = next;
            }
        }
    }
}

/// Second spellings of one value. Bytes changed at random hardly ever hit these, and no test noticed when the checks were taken out.
#[test]
fn there_is_no_second_spelling() {
    let nine = [7u8; 9];
    let forms: Vec<(&str, Vec<u8>)> = vec![
        ("a byte string with a long head", vec![0x58, 1, 7]),
        ("a text with a long head", vec![0x78, 1, b'a']),
        ("a text with a head of eight bytes", [&[0x7b][..], &[0; 7], &[1, b'a']].concat()),
        ("a list with a long head", vec![0x98, 1, 1]),
        ("a map with a long head", vec![0xb8, 1, 0x61, b'a', 1]),
        ("a key with a long head", vec![0xa1, 0x78, 1, b'a', 1]),
        ("a list without a length", vec![0x9f, 1, 0xff]),
        ("a big number whose tag has a long head", [&[0xd8, 2, 0x49][..], &nine].concat()),
        ("a big number that starts with zeros", [&[0xc2, 0x4a, 0][..], &nine].concat()),
        ("a big number that is none", vec![0xc2, 0x41, 7]),
        ("another tag", vec![0xc1, 7]),
        ("a text that is no UTF-8", vec![0x61, 0xff]),
        ("a surrogate as UTF-8", vec![0x63, 0xed, 0xa0, 0x80]),
        ("a key that is no UTF-8", vec![0xa1, 0x61, 0xff, 1]),
        ("a key that is a double", vec![0xa1, 0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0, 1]),
        ("a key beyond 64 bits with sign", [&[0xa1, 0x1b, 0x80][..], &[0; 7], &[1]].concat()),
    ];
    for (why, bytes) in forms {
        let mut store = Store::new();
        assert!(store.build(&bytes, None).is_err(), "{why}");
        if bytes[0] >> 5 != 4 && bytes[0] >> 5 != 5 {
            let witness = [&[0, 1][..], &(bytes.len() as u32).to_le_bytes(), &bytes].concat();
            assert!(store.open_witness(&h("value", &[&bytes]), &witness, WIDE).is_err(), "{why}, in a witness");
        }
    }
    let mut store = Store::new();
    let tree = store.build(&[0xa0], None).unwrap();
    for step in [&[][..], &[1, 0xff], &[3, 1], &[3, 0, 0, 0, 0, 0, 0, 0, 0, 0], &[4, 1], &[0]] {
        assert!(store.get(tree, &[step.to_vec()]).is_err(), "{step:?}");
    }
}

/// Every byte of the root counts. No test noticed when only its first 16, or its first 31, were compared.
#[test]
fn a_root_is_compared_whole() {
    let mut store = Store::new();
    let tree = store.build(&[0x82, 5, 6], None).unwrap();
    let (root, proof) = (store.digest(tree), store.prove(tree, &[num(1)], true).unwrap());
    for i in 0..32 {
        let mut other = root;
        other[i] ^= 1;
        assert!(matches!(store.open_witness(&other, &proof, WIDE), Err(Error::Witness(_))), "byte {i}");
    }
}

/// A witness of a private state that is made without leave to show neighbours shows no entry that was not asked for, and is refused only when it would.
#[test]
fn neighbours_are_shown_only_with_leave() {
    let pool = pool();
    let mut count = [0usize; 3];
    for seed in rounds(1500) {
        let mut r = Rng::new(seed ^ 0x4e16);
        let key = Place::root(&[seed as u8; 32]);
        let most = 1 + r.below(30);
        let now = state(&mut r, &pool, most);
        let mut store = Store::new();
        let tree = store.build(&now.cbor(), Some(&key.theirs())).unwrap();
        for _ in 0..8 {
            let read_only = r.one_in(2);
            let edits = if read_only { vec![] } else { changes(&mut r, &now, &pool, 3) };
            let path = asked(&mut r, &now, &pool, 1).pop().unwrap();
            let paths: Vec<&Path> = if read_only { vec![&path] } else { edits.iter().map(|e| &e.0).collect() };
            let run = |store: &mut Store, leave: bool| {
                store.start_recording();
                let made = if read_only { store.get(tree, &path).is_ok() } else { with_edits(&edits, |e| store.edit(tree, e, Some(Keys::State(&StateKeys::new(&[key.theirs()]).unwrap())))).map(|t| store.release(t)).is_ok() };
                (made, store.recorded(tree, leave))
            };
            let (made, with) = run(&mut store, true);
            let (_, without) = run(&mut store, false);
            let mut shown = vec![];
            places_shown(&Parse::whole(&with.unwrap()), &mut shown);
            let mut asked_for: Vec<D> = paths.iter().flat_map(|p| p.iter().map(|s| place(s))).collect();
            asked_for.sort();
            let others = shown.iter().any(|p| asked_for.binary_search(p).is_err());
            match without {
                Ok(_) => { count[0] += 1; assert!(!others, "seed {seed}: {paths:?}") }
                Err(e) => { assert_eq!(e, Error::Neighbour); count[if others { 1 } else { 2 }] += 1 }
            }
            // By counts, so that it does not depend on who happens to stand beside
            if made && read_only {
                let missing = (0..path.len()).find(|i| now.at(&path[..i + 1]).is_none());
                let some = missing.is_some_and(|i| matches!(now.at(&path[..i]), Some(Val::Map(m)) if !m.is_empty()));
                assert_eq!(run(&mut store, false).1.is_err(), some, "seed {seed}: {path:?}");
            }
        }
    }
    println!("shown without leave {}, refused with a neighbour in it {}, refused by the count alone {}", count[0], count[1], count[2]);
}
