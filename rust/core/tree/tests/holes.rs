//! What the review found: each test says how it should be, and fails today. (`cargo test --test holes`)
mod common;
use chronolog_tree::{layout, Answer, Edit, Error, Limits, Salted, Store, What};
use common::{num, place, txt};

const WIDE: Limits = Limits { bytes: 1 << 24, nodes: 1 << 20 };
const ONE: What = What::Value(&[1]);

/// A state that `build` takes and nobody can prove: a text over 4 KB inside 64 lists. The builder counts it as a value, the reader as a 65th container.
#[test]
fn every_state_that_can_be_built_can_be_proven() {
    let mut store = Store::new();
    let long = [&[0x59, 0x10, 0x01][..], &[7; 4097]].concat();
    let tree = store.build(&[vec![0x81; 64], long].concat(), None).unwrap();
    let root = store.digest(tree);
    let path = vec![num(0); 64];
    let proof = store.prove(tree, &path, None).unwrap();
    assert_eq!(Store::new().open_witness(&root, &proof, WIDE).map(|_| ()), Ok(()));
}

/// Zeros as salt make the same `top` as no salt, so a public container can be handed over in the form for private ones. It opens under the honest root, and
/// then an honest edit "makes no sense": whoever brings the witness makes a judge refuse somebody else's step.
#[test]
fn a_public_state_does_not_open_as_a_private_one() {
    let mut store = Store::new();
    let tree = store.build(&[0x80], None).unwrap();
    let root = store.digest(tree);
    let witness = [&[1, 4][..], &[0; 8], &[0; 16]].concat();
    let mut judge = Store::new();
    if let Ok(part) = judge.open_witness(&root, &witness, WIDE) {
        let path = [num(0)];
        let after = judge.edit(part, &[Edit { path: &path, what: ONE }], None).map(|t| judge.digest(t));
        assert_eq!(after, store.edit(tree, &[Edit { path: &path, what: ONE }], None).map(|t| store.digest(t)));
    }
}

/// With a wrong secret an edit gives a root that no whole tree has, instead of a refusal, although each container that is opened shows its salt.
#[test]
fn an_edit_with_a_wrong_secret_is_refused() {
    let (right, wrong) = (Salted::root(&[1; 32]), Salted::root(&[2; 32]));
    let mut store = Store::new();
    let tree = store.build(&[0x82, 1, 2], Some(&right)).unwrap();
    let path = [num(0)];
    let edit = [Edit { path: &path, what: What::Value(&[3]) }];
    assert!(matches!(store.edit(tree, &edit, Some(&wrong)), Err(Error::Edit(_))), "a private state with a wrong secret");
}
#[test]
fn an_edit_of_a_public_state_with_a_secret_is_refused() {
    let mut store = Store::new();
    let tree = store.build(&[0x82, 1, 2], None).unwrap();
    let path = [num(0)];
    let edit = [Edit { path: &path, what: What::Value(&[3]) }];
    assert!(matches!(store.edit(tree, &edit, Some(&Salted::root(&[1; 32]))), Err(Error::Edit(_))));
}

/// The rule that a private state is changed only with its secret is looked at on the way through, so replacing the whole goes past it.
#[test]
fn a_private_state_is_not_replaced_by_a_public_one() {
    let mut store = Store::new();
    let tree = store.build(&[0x81, 1], Some(&Salted::root(&[1; 32]))).unwrap();
    assert!(matches!(store.edit(tree, &[Edit { path: &[], what: What::Value(&[0x81, 2]) }], None), Err(Error::Edit(_))));
}

/// "Private domains put a salt into every value": a record gets none, so whoever is shown the entry beside it tries out what it can be.
#[test]
fn a_neighbours_record_cannot_be_guessed_in_a_private_domain() {
    let salts = Salted::root(&[1; 32]);
    let account = |balance: u8| { let mut b = [0; 64]; b[0] = balance; b };
    let mut store = Store::new();
    let empty = store.build(&[0x80], Some(&salts)).unwrap();
    let (mine, theirs) = ([num(0)], [num(1)]);
    let (a, b) = (account(5), account(77));
    let tree = store.edit(empty, &[Edit { path: &mine, what: What::Record(&a) }, Edit { path: &theirs, what: What::Record(&b) }], Some(&salts)).unwrap();
    let proof = store.prove(tree, &mine, Some(&salts)).unwrap();
    let guessed = (0..=255).find(|n| { let d = chronolog_tree::record(&account(*n)); proof.windows(32).any(|w| w == d) });
    assert_eq!(guessed, None, "read from a proof about somebody else's account");
}

/// A proof that a key is not there shows the neighbour's place, which is a hash without salt: names are easy to try out.
#[test]
fn a_neighbours_key_cannot_be_guessed_in_a_private_domain() {
    let salts = Salted::root(&[1; 32]);
    let mut store = Store::new();
    let tree = store.build(&[0xa1, 0x65, b'a', b'l', b'i', b'c', b'e', 1], Some(&salts)).unwrap();
    let proof = store.prove(tree, &[txt("bob")], Some(&salts)).unwrap();
    let guessed = ["zoe", "carol", "alice"].into_iter().find(|name| proof.windows(32).any(|w| w == place(&txt(name))));
    assert_eq!(guessed, None, "read from a proof about bob");
}

/// The salt follows from the place alone, so it stays when the value changes. Who was once shown the value there, and later only its neighbour, can try out
/// the new one, though they never were a reader.
#[test]
fn a_salt_shown_once_does_not_open_later_values() {
    let salts = Salted::root(&[1; 32]);
    let mut store = Store::new();
    let tree = store.build(&[0x82, 5, 6], Some(&salts)).unwrap();
    let shown = store.prove(tree, &[num(1)], Some(&salts)).unwrap();
    // form, list, count, salt, inner, stub; then the value: tag, salt
    let salt: layout::Salt = shown[1 + 25 + 1 + 33 + 1..][..16].try_into().unwrap();
    let path = [num(1)];
    let later = store.edit(tree, &[Edit { path: &path, what: What::Value(&[9]) }], Some(&salts)).unwrap();
    let neighbour = store.prove(later, &[num(0)], Some(&salts)).unwrap();
    let guessed = (0..24u8).find(|n| { let d = layout::value(&[*n], Some(&salt)); neighbour.windows(32).any(|w| w == d) });
    assert_eq!(guessed, None, "the value that came later");
}

/// Whoever holds a private witness without the secret can read it, but what they write from it opens nowhere, and nothing says so.
#[test]
fn a_witness_made_from_a_private_witness_opens() {
    let salts = Salted::root(&[1; 32]);
    let mut store = Store::new();
    let tree = store.build(&[0x82, 5, 6], Some(&salts)).unwrap();
    let root = store.digest(tree);
    store.start_recording();
    for i in 0..2 { store.get(tree, &[num(i)]).unwrap(); }
    let both = store.recorded(tree, Some(&salts));
    let mut reader = Store::new();
    let part = reader.open_witness(&root, &both, WIDE).unwrap();
    let one = reader.prove(part, &[num(1)], None).unwrap();
    assert!(Store::new().open_witness(&root, &one, WIDE).is_ok());
}

/// `DenseList` on a machine of 32 bits: a number is cut to its lower half. It holds on 64 bits; `cargo test --target i686-unknown-linux-gnu` or wasm32 shows it.
#[test]
fn a_dense_list_has_nothing_past_its_end() {
    let list = chronolog_tree::DenseList::new(vec![[1; 32], [2; 32]]);
    assert_eq!(list.get(1 << 32), None);
}

/// Not a hole, but close: the reads above give this for the state that stands.
#[test]
fn the_honest_ways_still_work() {
    let mut store = Store::new();
    let tree = store.build(&[0x82, 5, 6], None).unwrap();
    assert!(matches!(store.get(tree, &[num(1)]), Ok(Answer::Value(_, [6]))));
}

/// A reader takes no count over 2^53 - 1, but an edit makes one: the state that comes out has a root and no proof. Only a list whose root says it has that
/// many items gets there, so only dishonest signers do.
#[test]
fn an_edit_does_not_count_further_than_a_reader() {
    use common::{Parse, N};
    let last = (1u64 << 53) - 2;
    let count = last + 1;
    let edge = (0..53).fold(N::Value(None, vec![1]), |below, level| if last >> level & 1 == 1 { N::LInner(Box::new(N::Stub([5; 32])), Some(Box::new(below))) } else { N::LInner(Box::new(below), None) });
    let list = N::List(count, None, Some(Box::new(edge)));
    assert_eq!(Parse::whole(&list.bytes(false)), list);
    let mut store = Store::new();
    let tree = store.open_witness(&list.digest(0), &list.bytes(false), WIDE).unwrap();
    let path = [num(count as i64)];
    if let Ok(after) = store.edit(tree, &[Edit { path: &path, what: ONE }], None) {
        let (root, proof) = (store.digest(after), store.prove(after, &path, None).unwrap());
        assert_eq!(store.open_witness(&root, &proof, WIDE).map(|_| ()), Ok(()));
    }
}
