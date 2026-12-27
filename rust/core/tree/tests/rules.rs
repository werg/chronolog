//! Rules of docs/STATE_TREE.md that each stop one attack or one mishap, with the smallest input that would show it.
mod common;
use chronolog_tree::{layout, Answer, Edit, EditKey, EditKeys, Error, Id, Key, Keys, Limits, StateKeys, Store, What};
use common::{num, place, txt, Parse, N};

const WIDE: Limits = Limits { bytes: 1 << 24, nodes: 1 << 20 };
const ONE: What = What::Value(&[1]);
fn mine() -> Key {
    Key::root(&[1; 32])
}
/// State keys made of these bytes, the oldest first.
fn all(keys: &[u8]) -> StateKeys {
    StateKeys::new(&keys.iter().map(|k| Key::root(&[*k; 32])).collect::<Vec<_>>()).unwrap()
}
fn set<'a>(path: &'a [Vec<u8>], what: What<'a>) -> [Edit<'a>; 1] {
    [Edit { path, what }]
}

/// An amount's key is marked, so it is another place than the plain one. Nothing but a whole number from 0 on stands there, and in a map of amounts nothing but amounts.
#[test]
fn an_amount_stands_in_a_table_and_nothing_else_does() {
    let (table, gold) = ([&[layout::AMOUNTS], &txt("money")[..]].concat(), [&[layout::AMOUNT], &txt("gold")[..]].concat());
    let within = [&[layout::AMOUNTS], &txt("eu")[..]].concat();
    let paths = |all: &[&[&Vec<u8>]], ok: bool| {
        for path in all {
            assert_eq!(layout::path_ok(&path.iter().map(|step| step.to_vec()).collect::<Vec<_>>()), ok, "{path:?}");
        }
    };
    let plain = txt("money");
    paths(&[&[], &[&plain], &[&table], &[&table, &gold], &[&table, &within, &gold], &[&plain, &table, &gold]], true);
    paths(&[&[&gold], &[&plain, &gold], &[&table, &plain], &[&table, &gold, &gold], &[&table, &gold, &plain], &[&table, &gold, &table]], false);
    assert!(!layout::step_ok(&[&[layout::AMOUNT], &gold[..]].concat()) && !layout::step_ok(&[layout::AMOUNT]));

    let (mut store, amount, row) = (Store::new(), vec![table.clone(), gold.clone()], vec![plain.clone(), txt("gold")]);
    let start = store.build(&[0xa0], None).unwrap();
    let maps = [Edit { path: &row[..1], what: What::Value(&[0xa0]) }, Edit { path: &amount[..1], what: What::Value(&[0xa0]) }];
    let maps = store.edit(start, &maps, None).unwrap();
    let paid = store.edit(maps, &set(&amount, What::Value(&[5])), None).unwrap();
    let both = store.edit(paid, &set(&row, What::Value(&[0x61, b'x'])), None).unwrap();
    assert!(store.digest(paid) != store.digest(both));
    let other = store.edit(maps, &set(&row, What::Value(&[0x61, b'x'])), None).unwrap();
    let other = store.edit(other, &set(&amount, What::Value(&[5])), None).unwrap();
    assert_eq!(store.digest(both), store.digest(other));
    let proof = store.prove(both, &amount, false).unwrap();
    let shown = store.open_witness(&store.digest(both), &proof, WIDE).unwrap();
    assert!(matches!(store.get(shown, &amount), Ok(Answer::Value(_, value)) if value == [5]));

    for what in [&[0x20][..], &[0x61, b'x'], &[0xa0], &[0x80], &[0xf6]] {
        assert!(store.edit(both, &set(&amount, What::Value(what)), None).is_err(), "{what:?}");
    }
    assert!(store.edit(both, &set(&amount[..1], What::Value(&[1])), None).is_err());
    assert!(store.edit(both, &set(&amount, What::Value(&[0xc2, 0x49, 1, 0, 0, 0, 0, 0, 0, 0, 0])), None).is_ok());
    // A value that is written as a whole has none in it
    assert!(store.build(&[0xa1, 0xc9, 0x61, b'x', 0xa0], None).is_err());
}

/// Whoever fills a ledger's state to the last step must not bring its exits to a stop.
#[test]
fn every_state_that_can_be_built_can_be_proven() {
    let long = [&[0x59, 0x10, 0x01][..], &[7; 4097]].concat();
    for (depth, inner) in [(256, long), (256, vec![1]), (256, vec![0x80]), (255, vec![0x81, 0xa0])] {
        for key in [None, Some(&mine())] {
            let mut store = Store::new();
            let tree = store.build(&[vec![0x81; depth], inner.clone()].concat(), key).unwrap();
            let path = vec![num(0); 256];
            let proof = store.prove(tree, &path, false).unwrap();
            let limits = Limits::of(1, 0, 256, 0, inner.len().min(4099));
            let part = store.open_witness(&store.digest(tree), &proof, limits).unwrap();
            assert_eq!(store.get(part, &path).map(|a| a != Answer::Nothing), Ok(true));
            // And nothing lies deeper
            let keys = all(&[1]);
            assert!(store.edit(tree, &set(&vec![num(0); 257], ONE), key.map(|_| Keys::State(&keys))).is_err());
            assert_eq!(store.get(tree, &vec![num(0); 257]), Ok(Answer::Nothing));
        }
    }
}

/// Otherwise whoever brings the witness could make a judge refuse somebody else's honest step.
#[test]
fn a_public_state_does_not_open_as_a_private_one_or_the_reverse() {
    let mut store = Store::new();
    let public = store.build(&[0x80], None).unwrap();
    let private = store.build(&[0x80], Some(&mine())).unwrap();
    let empty_list = [0u8; 8];
    for salt in [[0; 32], layout::salt(&mine().secret, &store.digest(public))] {
        for tree in [public, private] {
            let opened = store.open_witness(&store.digest(tree), &[&[1, 4][..], &salt, &empty_list].concat(), WIDE).is_ok();
            assert_eq!(opened, tree == private && salt != [0; 32]);
        }
    }
    assert!(store.open_witness(&store.digest(private), &[&[0, 4][..], &empty_list].concat(), WIDE).is_err());
}

#[test]
fn an_edit_needs_the_right_key_and_no_needless_one() {
    let (wrong, right) = (all(&[2]), all(&[1]));
    let (wrong, right) = (Keys::State(&wrong), Keys::State(&right));
    let mut store = Store::new();
    let private = store.build(&[0x82, 1, 2], Some(&mine())).unwrap();
    let public = store.build(&[0x82, 1, 2], None).unwrap();
    let nodes = store.nodes();
    // Also at the empty path: a private state is not replaced by a public one, nor the reverse
    for path in [vec![num(0)], vec![num(2)], vec![]] {
        for (tree, keys) in [(private, None), (public, Some(right))] {
            assert!(matches!(store.edit(tree, &set(&path, ONE), keys), Err(Error::Edit(_))), "{path:?}");
        }
        // Whoever has only another key knows nothing about the edit
        assert_eq!(store.edit(private, &set(&path, ONE), Some(wrong)), Err(Error::Key(store.digest(private))), "{path:?}");
        for (tree, keys) in [(private, Some(right)), (public, None)] {
            let next = store.edit(tree, &set(&path, ONE), keys).unwrap();
            store.release(next);
        }
    }
    assert_eq!(store.nodes(), nodes);
    // A root that was not handed over is missing, before any key is looked at
    for form in 0..2 {
        for (tree, keys) in [(private, None), (private, Some(wrong)), (public, None)] {
            let root = store.digest(tree);
            let closed = store.open_witness(&root, &[&[form, 0][..], &root].concat(), WIDE).unwrap();
            assert_eq!(store.edit(closed, &set(&[], ONE), keys), Err(Error::Missing(root)));
        }
    }
}

/// The tree cannot see this. A judge has to compare the hash of the keys with the one the signer committed to, before anything follows from the root.
#[test]
fn keys_from_somebody_else_count_only_with_the_signers_hash_because_a_wrong_one_can_give_a_wrong_root() {
    let mut store = Store::new();
    let tree = store.build(&[0x82, 1, 2], Some(&mine())).unwrap();
    let path = [num(2)];
    let edit = set(&path, ONE);
    let honest = store.keys_of_edit(tree, &edit, &all(&[1])).unwrap();
    let committed = honest.hash();
    let mut keys: Vec<_> = honest.iter().cloned().collect();
    assert_eq!(keys.iter().map(|k| k.0.len()).collect::<Vec<_>>(), [0, 1]);
    keys[1].1.secret[31] ^= 1;
    let forged = EditKeys::new(keys).unwrap();
    let (right, wrong) = (store.edit(tree, &edit, Some(Keys::Edit(&honest))).unwrap(), store.edit(tree, &edit, Some(Keys::Edit(&forged))).unwrap());
    assert_ne!(store.digest(right), store.digest(wrong));
    assert_ne!(forged.hash(), committed);
}

/// The keys of an edit are enough for it, and for no guess at the entry beside it.
#[test]
fn the_keys_of_an_edit_do_not_open_the_entry_beside_it() {
    let mut store = Store::new();
    // { a: 5, b: 6 }, and b is changed
    let tree = store.build(&[0xa2, 0x61, b'a', 5, 0x61, b'b', 6], Some(&mine())).unwrap();
    let (a, b) = ([txt("a")], [txt("b")]);
    let edit = set(&b, ONE);
    let keys = store.keys_of_edit(tree, &edit, &all(&[1])).unwrap();
    assert!(keys.iter().all(|k| k.1.inside.is_none()));
    let beside = store.get(tree, &a).map(|x| match x { Answer::Value(d, _) => d, _ => unreachable!() }).unwrap();
    let digest = layout::value(&[5]);
    let blind = |secret: &[u8; 32]| layout::blind(&layout::salt(secret, &digest), &digest);
    assert_eq!(blind(&store.keys_at(tree, &a, &all(&[1])).unwrap().last().secret), beside);
    for (_, key) in keys.iter() {
        // As it is, or as if it led further
        let at = layout::At::Member(place(&a[0]));
        for secret in [key.secret, layout::secret(&key.secret, &at), layout::inside(&key.secret, &at)] {
            assert_ne!(blind(&secret), beside);
        }
    }
    assert!(matches!(store.edit(tree, &set(&a, ONE), Some(Keys::Edit(&keys))), Err(Error::Edit(_))));
}

/// A record is blinded as everything is, so whoever is shown the entry beside it cannot try out what it is.
#[test]
fn a_neighbours_record_cannot_be_guessed_in_a_private_state() {
    let account = |balance: u8| { let mut b = [0; 64]; b[0] = balance; b };
    let keys = all(&[1]);
    let keys = Keys::State(&keys);
    let mut store = Store::new();
    let empty = store.build(&[0x80], Some(&mine())).unwrap();
    let (first, second) = ([num(0)], [num(1)]);
    let (a, b) = (account(5), account(77));
    let tree = store.edit(empty, &[Edit { path: &first, what: What::Record(&a) }, Edit { path: &second, what: What::Record(&b) }], Some(keys)).unwrap();
    let proof = store.prove(tree, &first, false).unwrap();
    let shown = |n: u8| { let d = chronolog_tree::record(&account(n)); proof.windows(32).any(|w| w == d) };
    assert_eq!((0..=255).find(|n| shown(*n)), None);
    let one = store.open_witness(&store.digest(tree), &proof, WIDE).unwrap();
    assert!(matches!(store.get(one, &first), Ok(Answer::Record(_, r)) if *r == a));
}

/// The place of a key has no secret in it, so a name can be tried out. Whoever makes such a proof has to say that this is fine.
#[test]
fn a_neighbours_key_is_shown_only_with_leave() {
    let mut store = Store::new();
    let tree = store.build(&[0xa1, 0x65, b'a', b'l', b'i', b'c', b'e', 1], Some(&mine())).unwrap();
    let bob = [txt("bob")];
    assert_eq!(store.prove(tree, &bob, false), Err(Error::Neighbour));
    let proof = store.prove(tree, &bob, true).unwrap();
    assert!(proof.windows(32).any(|w| w == place(&txt("alice"))), "what the leave is for");
    // A public state hides nothing
    let public = store.build(&[0xa1, 0x65, b'a', b'l', b'i', b'c', b'e', 1], None).unwrap();
    assert!(store.prove(public, &bob, false).is_ok());
}

/// The salt follows from the content, so whoever was shown a value once cannot try out the next one there. They recognise the old one if it comes back.
#[test]
fn a_salt_shown_once_does_not_open_later_values() {
    let keys = all(&[1]);
    let keys = Keys::State(&keys);
    let mut store = Store::new();
    let tree = store.build(&[0x82, 5, 6], Some(&mine())).unwrap();
    let salt = |proof: &[u8]| match Parse::whole(proof) {
        N::List(_, _, Some(root)) => match *root { N::LInner(_, Some(item)) => match *item { N::Value(Some(salt), _) => salt, _ => unreachable!() }, _ => unreachable!() },
        _ => unreachable!(),
    };
    let shown = salt(&store.prove(tree, &[num(1)], false).unwrap());
    let path = [num(1)];
    let later = store.edit(tree, &set(&path, What::Value(&[9])), Some(keys)).unwrap();
    let neighbour = store.prove(later, &[num(0)], false).unwrap();
    let guess = |proof: &[u8]| (0..24u8).find(|n| { let d = layout::blind(&shown, &layout::value(&[*n])); proof.windows(32).any(|w| w == d) });
    assert_eq!(guess(&neighbour), None, "the value that came later");
    let back = store.edit(later, &set(&path, What::Value(&[6])), Some(keys)).unwrap();
    assert_eq!(guess(&store.prove(back, &[num(0)], false).unwrap()), Some(6), "the same value again");
}

/// Whoever holds a private witness can hand on a part of it without any key.
#[test]
fn a_witness_made_from_a_private_witness_opens() {
    let mut store = Store::new();
    let tree = store.build(&[0x82, 5, 6], Some(&mine())).unwrap();
    let root = store.digest(tree);
    store.start_recording();
    for i in 0..2 { store.get(tree, &[num(i)]).unwrap(); }
    let both = store.recorded(tree, false).unwrap();
    let mut reader = Store::new();
    let part = reader.open_witness(&root, &both, WIDE).unwrap();
    let one = reader.prove(part, &[num(1)], false).unwrap();
    assert_eq!(one, store.prove(tree, &[num(1)], false).unwrap());
    let end = reader.open_witness(&root, &one, WIDE).unwrap();
    assert!(matches!(reader.get(end, &[num(1)]), Ok(Answer::Value(_, [6]))));
    assert!(matches!(reader.get(end, &[num(0)]), Err(Error::Missing(_))));
}

/// A recording inside another one ends alone, and the outer has all of it.
#[test]
fn a_proof_made_while_a_witness_is_recorded_leaves_that_whole() {
    let mut store = Store::new();
    let tree = store.build(&[0x84, 5, 6, 7, 8], None).unwrap();
    store.start_recording();
    store.get(tree, &[num(0)]).unwrap();
    let inner = store.prove(tree, &[num(3)], false).unwrap();
    let outer = store.recorded(tree, false).unwrap();
    assert_eq!(inner, store.prove(tree, &[num(3)], false).unwrap());
    let part = store.open_witness(&store.digest(tree), &outer, WIDE).unwrap();
    for (i, there) in [(0, true), (1, false), (2, false), (3, true)] {
        assert_eq!(store.get(part, &[num(i)]).is_ok(), there, "{i}");
    }
}

/// On a machine of 32 bits a number must not be cut to its lower half: `--target wasm32-wasip1` shows it.
#[test]
fn a_dense_list_has_nothing_past_its_end() {
    let list = chronolog_tree::DenseList::new(vec![[1; 32], [2; 32]]);
    assert_eq!(list.get(1 << 32), None);
    assert_eq!(list.path(1 << 32), [[0; 32]]);
}

/// A reader takes no count over 2^53 - 1, so an edit makes none.
#[test]
fn an_edit_does_not_count_further_than_a_reader() {
    let last = (1u64 << 53) - 2;
    let count = last + 1;
    let edge = (0..53).fold(N::Value(None, vec![1]), |below, level| if last >> level & 1 == 1 { N::LInner(Box::new(N::Stub([5; 32])), Some(Box::new(below))) } else { N::LInner(Box::new(below), None) });
    let list = N::List(count, None, Some(Box::new(edge)));
    let mut store = Store::new();
    let tree = store.open_witness(&list.digest(0), &list.bytes(false), WIDE).unwrap();
    assert!(matches!(store.edit(tree, &set(&[num(count as i64)], ONE), None), Err(Error::Edit(_))));
    // The last one can still be changed
    assert!(store.edit(tree, &set(&[num(last as i64)], ONE), None).is_ok());
    let (a, b) = (txt("a"), txt("b"));
    let map = N::Map(count, None, Box::new(N::Leaf(place(&a), Box::new(N::Value(None, vec![1])))));
    assert!(store.open_witness(&map.digest(0), &map.bytes(false), WIDE).is_err(), "one entry shown, and nothing closed");
    let left = !common::bit(&place(&b), 0);
    let closed = |d: u8| Box::new(N::Stub([d; 32]));
    let map = N::Map(count, None, Box::new(if left { N::MInner(Box::new(N::Leaf({ let mut p = place(&b); p[31] ^= 1; p }, closed(3))), closed(5)) } else { N::MInner(closed(5), Box::new(N::Leaf({ let mut p = place(&b); p[31] ^= 1; p }, closed(3)))) }));
    let tree = store.open_witness(&map.digest(0), &map.bytes(false), WIDE).unwrap();
    assert!(matches!(store.edit(tree, &set(&[b], ONE), None), Err(Error::Edit(_))));
}

/// A device's fault and no verdict: nothing stays behind, and the other trees go on.
#[test]
fn a_store_that_is_full_says_so_and_keeps_its_trees() {
    let mut store = Store::with_most(40);
    let tree = store.build(&[0x83, 1, 2, 3], None).unwrap();
    let (root, nodes) = (store.digest(tree), store.nodes());
    let large = [&[0x98, 100][..], &[7; 100]].concat();
    assert_eq!(store.build(&large, None), Err(Error::Memory));
    assert_eq!(store.edit(tree, &set(&[num(3)], What::Value(&large)), None), Err(Error::Memory));
    let mut whole = Store::new();
    let other = whole.build(&large, None).unwrap();
    whole.start_recording();
    for i in 0..100 { whole.get(other, &[num(i)]).unwrap(); }
    let witness = whole.recorded(other, false).unwrap();
    assert_eq!(store.open_witness(&whole.digest(other), &witness, WIDE), Err(Error::Memory));
    assert_eq!((store.nodes(), store.digest(tree)), (nodes, root));
    let next = store.edit(tree, &set(&[num(3)], ONE), None).unwrap();
    assert!(matches!(store.get(next, &[num(3)]), Ok(Answer::Value(_, [1]))));
    store.release(tree);
    store.release(next);
    assert_eq!(store.nodes(), 0);
}

/// A recording has what was looked into in the tree it is for, and nothing that a node before it left behind.
#[test]
fn a_recording_starts_clean_where_a_node_is_used_again() {
    let mut store = Store::new();
    store.start_recording();
    let first = store.build(&[0x82, 5, 6], None).unwrap();
    for i in 0..2 { store.get(first, &[num(i)]).unwrap(); }
    store.release(first);
    let second = store.build(&[0x82, 7, 8], None).unwrap();
    let root = store.digest(second);
    assert_eq!(store.recorded(second, false).unwrap(), [&[0, 0][..], &root].concat());
}

/// Every witness that shows neighbours needs leave: also that of a refused edit, of the question whether keys cover one, and one around another.
#[test]
fn leave_is_asked_for_wherever_a_neighbour_is_shown() {
    let keys = all(&[1]);
    let keys = Keys::State(&keys);
    let mut store = Store::new();
    let tree = store.build(&[0xa1, 0x61, b'a', 1], Some(&mine())).unwrap();
    let through = [txt("b"), txt("c")];
    let mut record = |look: &mut dyn FnMut(&mut Store)| {
        store.start_recording();
        look(&mut store);
        store.recorded(tree, false)
    };
    assert_eq!(record(&mut |s| { s.covered(tree, &set(&through, ONE), Some(keys)).unwrap(); }), Err(Error::Neighbour));
    assert_eq!(record(&mut |s| { s.edit(tree, &set(&through, ONE), Some(keys)).unwrap_err(); }), Err(Error::Neighbour));
    assert_eq!(record(&mut |s| { s.prove(tree, &[txt("b")], true).unwrap(); }), Err(Error::Neighbour));
    assert!(record(&mut |s| { s.get(tree, &[txt("a")]).unwrap(); }).is_ok());
    // What was looked for in a private state meanwhile says nothing about a public one
    let public = store.build(&[0x81, 1], None).unwrap();
    store.start_recording();
    store.get(tree, &[txt("b")]).unwrap();
    store.get(public, &[num(0)]).unwrap();
    assert!(store.recorded(public, false).is_ok());
}

/// So nobody has to open anything to answer it.
#[test]
fn a_path_longer_than_a_state_is_deep_leads_nowhere_also_where_all_is_closed() {
    let mut store = Store::new();
    let tree = store.build(&[0x81, 1], None).unwrap();
    let root = store.digest(tree);
    let closed = store.open_witness(&root, &[&[0, 0][..], &root].concat(), WIDE).unwrap();
    assert_eq!(store.get(closed, &vec![num(0); 257]), Ok(Answer::Nothing));
    assert_eq!(store.get(closed, &vec![num(0); 256]), Err(Error::Missing(root)));
}

/// The hash is over these bytes, so nobody may write the same keys in two ways.
#[test]
fn keys_have_one_spelling() {
    let with = |path: &[u8], key| EditKeys::new(vec![(path.iter().map(|b| txt(&char::from(*b).to_string())).collect(), key)]).unwrap().bytes();
    let key = EditKey { secret: [5; 32], inside: Some([6; 32]), old: None };
    let one = |path: &[u8]| with(path, key);
    let (a, ab, b) = (one(b"a"), one(b"ab"), one(b"b"));
    assert_eq!(EditKeys::read(&[&a[..], &ab, &b].concat()).unwrap().iter().count(), 3);
    for bad in [[&b[..], &a].concat(), [&a[..], &a].concat(), [&ab[..], &a].concat(), a[..a.len() - 1].to_vec(), [&a[..], &[0]].concat()] {
        assert!(matches!(EditKeys::read(&bad), Err(Error::Edit(_))));
    }
    // An unknown form, and a step that is none
    for (at, byte) in [(4 + 4 + 2, 5), (4 + 4 + 2, 0), (4 + 4, 9)] {
        let mut bad = a.clone();
        bad[at] = byte;
        assert!(matches!(EditKeys::read(&bad), Err(Error::Edit(_))));
    }
    // The four forms, and an old secret that is no other
    for (form, inside, old) in [(1, None, None), (2, Some([6; 32]), None), (3, None, Some([7; 32])), (4, Some([6; 32]), Some([7; 32]))] {
        let key = EditKey { secret: [5; 32], inside, old };
        let bytes = with(b"a", key);
        assert_eq!((bytes[10], bytes.len()), (form, 11 + 32 * (1 + inside.iter().count() + old.iter().count())));
        assert_eq!(EditKeys::read(&bytes).unwrap().iter().next().unwrap().1, key);
    }
    assert!(EditKeys::read(&with(b"a", EditKey { secret: [5; 32], inside: None, old: Some([5; 32]) })).is_err());
}

/// `{ money: { a: 5, b: 6 }, n: 1 }` under key 1. Then a member leaves, and the state gets key 2.
fn group(store: &mut Store) -> Id {
    store.build(&[&[0xa2, 0x61, b'n', 1, 0x65][..], b"money", &[0xa2, 0x61, b'a', 5, 0x61, b'b', 6]].concat(), Some(&mine())).unwrap()
}

/// What somebody who was put out can still try, and what not: docs/STATE_TREE.md §1.
#[test]
fn an_old_key_opens_no_place_written_after_the_removal_and_the_others_still() {
    type Path = Vec<Vec<u8>>;
    let mut store = Store::new();
    let tree = group(&mut store);
    let (money, a, b, n) = ([txt("money")], [txt("money"), txt("a")], [txt("money"), txt("b")], [txt("n")]);
    let after = store.edit(tree, &set(&a, What::Value(&[7])), Some(Keys::State(&all(&[1, 2])))).unwrap();
    let with = |store: &mut Store, path: &[Vec<u8>]| store.written_with(after, path, &all(&[1, 2])).unwrap();
    assert_eq!([&[][..], &money, &a, &b, &n].map(|p| with(&mut store, p)), [1, 1, 1, 0, 0]);
    // The former member's guesses at what is shown beside
    let old = store.keys_at(tree, &a, &all(&[1])).unwrap().last().secret;
    let beside = store.prove(after, &b, false).unwrap();
    // What stands beside in a map is closed together with its place
    let guess = |key: &Path, secret: &[u8; 32], proof: &[u8]| (0..24u8).find(|v| {
        let d = layout::value(&[*v]);
        let d = chronolog_tree::hash::pair(&chronolog_tree::keys::MAP_LEAF, &place(key.last().unwrap()), &layout::blind(&layout::salt(secret, &d), &d));
        proof.windows(32).any(|w| w == d)
    });
    let (a_path, b_path) = (a.to_vec(), b.to_vec());
    assert_eq!(guess(&a_path, &old, &beside), None);
    let new = store.keys_at(after, &a, &all(&[1, 2])).unwrap().last().secret;
    assert_eq!(guess(&a_path, &new, &beside), Some(7));
    // What nobody wrote since stands as it stood, and closes when it is set to what it is
    let old = store.keys_at(tree, &b, &all(&[1])).unwrap().last().secret;
    let beside = store.prove(after, &a, false).unwrap();
    assert_eq!(guess(&b_path, &old, &beside), Some(6));
    let closed = store.edit(after, &set(&b, What::Value(&[6])), Some(Keys::State(&all(&[1, 2])))).unwrap();
    assert_eq!(guess(&b_path, &old, &store.prove(closed, &a, false).unwrap()), None);
    assert_ne!(store.digest(closed), store.digest(after));
    // Their key alone makes no edit any more, and says nothing against one
    assert_eq!(store.edit(after, &set(&a, ONE), Some(Keys::State(&all(&[1])))), Err(Error::Key(store.digest(after))));
}

/// A step that is judged right where the key changes: the judge has the old secrets for what stands there and the new ones for what is written.
#[test]
fn a_judge_accepts_an_honest_step_at_the_change_of_the_key() {
    let mut store = Store::new();
    let tree = group(&mut store);
    let (path, keys) = ([txt("money"), txt("a")], all(&[1, 2]));
    let pay = set(&path, What::Value(&[4]));
    for (tree, forms) in [(tree, [3, 3, 1]), (store.edit(tree, &pay, Some(Keys::State(&keys))).unwrap(), [1, 1, 1])] {
        store.start_recording();
        let after = store.edit(tree, &pay, Some(Keys::State(&keys))).unwrap();
        let witness = store.recorded(tree, false).unwrap();
        let handed = store.keys_of_edit(tree, &pay, &keys).unwrap();
        assert_eq!(handed.iter().map(|k| 1 + k.1.inside.is_some() as i32 + 2 * k.1.old.is_some() as i32).collect::<Vec<_>>(), forms);
        let mut judge = Store::new();
        let part = judge.open_witness(&store.digest(tree), &witness, WIDE).unwrap();
        assert_eq!(judge.covered(part, &pay, Some(Keys::Edit(&handed))), Ok(true));
        let end = judge.edit(part, &pay, Some(Keys::Edit(&handed))).unwrap();
        assert_eq!(judge.digest(end), store.digest(after));
        // New secrets in the place of old ones do not cover it: that is the signer's fault
        let new = EditKeys::new(handed.iter().map(|k| (k.0.clone(), EditKey { old: None, ..k.1 })).collect()).unwrap();
        assert_eq!(judge.covered(part, &pay, Some(Keys::Edit(&new))), Ok(forms[0] == 1));
    }
}

/// One step puts a key in and the next takes it out, right after a new state key: the root is the same as in two batches, and another than before.
#[test]
fn a_key_that_came_and_went_leaves_the_same_root_in_one_batch_and_in_two() {
    let mut store = Store::new();
    let tree = group(&mut store);
    let (path, keys) = ([txt("money"), txt("c")], all(&[1, 2]));
    let keys = Some(Keys::State(&keys));
    let first = store.edit(tree, &set(&path, ONE), keys).unwrap();
    let two = store.edit(first, &set(&path, What::Gone), keys).unwrap();
    let one = store.edit(tree, &set(&path, What::Gone), keys).unwrap();
    assert_eq!(store.digest(one), store.digest(two));
    assert_ne!(store.digest(one), store.digest(tree), "the map was written, under the new key");
    // Under the key it has, taking away what is not there changes nothing
    let old = store.edit(tree, &set(&path, What::Gone), Some(Keys::State(&all(&[1])))).unwrap();
    assert_eq!(store.digest(old), store.digest(tree));
}

/// The keys of a place open it as a state of its own, and nothing beside it.
#[test]
fn a_place_is_a_state_of_its_own_for_whoever_has_its_keys() {
    let mut store = Store::new();
    let tree = group(&mut store);
    let (money, a, b) = ([txt("money")], [txt("money"), txt("a")], [txt("money"), txt("b")]);
    let after = store.edit(tree, &set(&a, What::Value(&[7])), Some(Keys::State(&all(&[1, 2])))).unwrap();
    let theirs = store.keys_at(after, &money, &all(&[1, 2])).unwrap();
    assert_eq!(theirs, store.keys_at(tree, &money, &all(&[1, 2])).unwrap());
    let root = match store.get(after, &money).unwrap() { Answer::Container(d, ..) => d, _ => unreachable!() };
    // All of it, as a witness of its own
    store.start_recording();
    for path in [&a, &b] { store.get(after, path).unwrap(); }
    let N::Map(_, _, whole) = Parse::whole(&store.recorded(after, false).unwrap()) else { unreachable!() };
    fn find(n: &N, at: &[u8; 32]) -> Option<N> { match n { N::Leaf(p, v) if p == at => Some((**v).clone()), N::MInner(l, r) => find(l, at).or_else(|| find(r, at)), _ => None } }
    let own = find(&whole, &place(&money[0])).unwrap();
    assert_eq!(own.digest(0), root);
    let mut few = Store::new();
    let part = few.open_witness(&root, &own.bytes(true), WIDE).unwrap();
    let next = few.edit(part, &set(&[txt("b")], ONE), Some(Keys::State(&theirs))).unwrap();
    let there = store.edit(after, &set(&b, ONE), Some(Keys::State(&all(&[1, 2])))).unwrap();
    let there = match store.get(there, &money).unwrap() { Answer::Container(d, ..) => d, _ => unreachable!() };
    assert_eq!(few.digest(next), there);
    assert!(matches!(store.edit(after, &set(&b, ONE), Some(Keys::State(&theirs))), Err(Error::Key(_))));
}

/// Otherwise a map would hold a key that no reader can ask for, and that has no spelling in CBOR.
#[test]
fn a_step_that_is_none_is_refused_everywhere() {
    let mut store = Store::new();
    let tree = store.build(&[0xa0], Some(&mine())).unwrap();
    let keys = all(&[1]);
    let keys = Keys::State(&keys);
    for step in [vec![], vec![9, 1], vec![1, 0xff], vec![3, 1]] {
        let path = [step];
        assert!(matches!(store.get(tree, &path), Err(Error::Edit(_))));
        assert!(matches!(store.edit(tree, &set(&path, ONE), Some(keys)), Err(Error::Edit(_))));
        assert!(matches!(store.covered(tree, &set(&path, ONE), Some(keys)), Err(Error::Edit(_))));
        assert!(matches!(store.keys_of_edit(tree, &set(&path, ONE), &all(&[1])), Err(Error::Edit(_))));
    }
}

/// A member whose place is a small number, which nobody can find for the real hash, has other keys than the item of that number.
#[test]
fn an_item_never_has_a_members_keys() {
    let key = mine();
    for n in [0u64, 1, 300, u64::MAX] {
        let mut place = [0; 32];
        place[..8].copy_from_slice(&n.to_le_bytes());
        let (item, member) = (key.member(&layout::At::Item(n)), key.member(&layout::At::Member(place)));
        assert!(item.secret != member.secret && item.inside != member.inside);
    }
}

/// One state in the place of another: whoever knows only its root comes to the same as whoever puts in all of it.
#[test]
fn a_state_put_in_by_its_root_is_the_state() {
    let names = [txt("topics"), txt("account/1")];
    let whole = [0xa2, 0x61, b'a', 5, 0x61, b'b', 0x81, 6];
    let state = all(&[1]);
    for private in [false, true] {
        let mut store = Store::new();
        // { topics: {}, x: 1 }
        let tree = store.build(&[0xa2, 0x61, b'x', 1, 0x66, b't', b'o', b'p', b'i', b'c', b's', 0xa0], private.then(mine).as_ref()).unwrap();
        let keys = private.then_some(Keys::State(&state));
        let put = store.edit(tree, &set(&names, What::Value(&whole)), keys).unwrap();
        // The keys of its place do for a state of its own
        let own = private.then(|| store.keys_at(tree, &names, &state).unwrap());
        let alone = store.build(&whole, own.as_ref().map(StateKeys::last)).unwrap();
        let root = store.digest(alone);
        let known = [Edit { path: &names, what: What::Known { root: &root, private } }];
        let by_root = store.edit(tree, &known, keys).unwrap();
        assert_eq!(store.digest(by_root), store.digest(put));
        // One who makes the step again needs no more than the keys of this edit
        if private {
            let step = store.keys_of_edit(tree, &known, &state).unwrap();
            assert_eq!(store.covered(tree, &known, Some(Keys::Edit(&step))), Ok(true));
            assert!(step.iter().last().unwrap().1.inside.is_none());
            let again = store.edit(tree, &known, Some(Keys::Edit(&step))).unwrap();
            assert_eq!(store.digest(again), store.digest(put));
        }
        assert_eq!(store.root_at(by_root, &names), Ok(Some(root)));
        assert_eq!(store.root_at(by_root, &[txt("topics"), txt("account/2")]), Ok(None));
        // What is in it is missing, and never "nothing"
        let inside = [&names[..], &[txt("a")]].concat();
        assert_eq!(store.get(by_root, &inside), Err(Error::Missing(root)));
        assert_eq!(store.edit(by_root, &set(&inside, ONE), keys), Err(Error::Missing(root)));
        // It can be read from the state it stands in
        let proof = store.prove(put, &inside, false).unwrap();
        let opened = store.open_witness(&store.digest(by_root), &proof, WIDE).unwrap();
        assert!(matches!(store.get(opened, &inside), Ok(Answer::Value(..))));
        let list = store.build(&[0x81, 0xa0], private.then(mine).as_ref()).unwrap();
        assert!(matches!(store.edit(list, &[Edit { path: &[num(0)], what: What::Known { root: &root, private } }], keys), Err(Error::Edit(_))));
        // Not the other kind of state, and not in place of the whole
        for (path, private) in [(&names[..], !private), (&[], private)] {
            assert!(matches!(store.edit(tree, &[Edit { path, what: What::Known { root: &root, private } }], keys), Err(Error::Edit(_))));
        }
    }
}
