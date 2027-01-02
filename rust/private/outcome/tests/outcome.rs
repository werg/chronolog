//! Acts that count, and everything that must not. `check.sh controls` names the test that sees each rule.
use chronolog_engine::rep3::Pair;
use chronolog_engine::seat::Run;
use chronolog_engine::{open_three, Circuit, Gate, Seat, Shares, Step};
use outcome::circuit::{opened, with_secrets};
use outcome::prepared::{act, inputs, prepare, Names, Terms};
use outcome::{accepted, index, leaf_text, Act, Batch, Hashes, Id, Owner, Shown, Standard, MOST_ATTEMPTS, MOST_SLOTS, MOST_WORD};

fn terms(draft: u8, payload: usize) -> Terms {
    Terms { draft: [draft; 32], batch: Batch { first: 0, slots: 3, attempts: 2 }, payload }
}
/// Owners 1, 2 …, whose seeds are 101, 102 …
struct World {
    terms: Terms,
    owners: Vec<Owner>,
    names: Vec<Names>,
}
impl World {
    fn new(terms: Terms, owners: u8) -> World {
        let names: Vec<Names> = (1..=owners).map(|o| Names::read(&terms, &[o; 32], &prepare(&terms, &[o; 32], &[100 + o; 32]).unwrap()).unwrap()).collect();
        let owners = names.iter().zip(1..).map(|(n, o)| Owner { id: [o; 32], root: n.root() }).collect();
        World { terms, owners, names }
    }
    /// Both secrets of each place, which only the owner has.
    fn secrets(&self, owner: usize, index: u64) -> Vec<[Id; 2]> {
        let bytes = inputs(&self.terms, &self.owners[owner].id, &[101 + owner as u8; 32], index).unwrap();
        let secret = |at: &[u64]| core::array::from_fn(|i| at[i] as u8);
        bytes.chunks_exact(64).map(|two| [secret(&two[..32]), secret(&two[32..])]).collect()
    }
    /// What a run opens for this word.
    fn opens(&self, owner: usize, index: u64, word: &[u8]) -> Vec<Id> {
        self.secrets(owner, index).iter().enumerate().map(|(p, two)| two[usize::from(word[p / 8] >> (p % 8) & 1)]).collect()
    }
    fn act(&mut self, slot: u64, attempt: u64, payload: &[u8]) -> Act {
        let j = index(&self.terms.batch, slot, attempt).unwrap();
        let word = [&(slot as u32).to_le_bytes()[..], payload].concat();
        let all: Vec<_> = (0..self.owners.len()).map(|o| self.opens(o, j, &word)).collect();
        let made = act(&mut self.names, j, &all).unwrap().unwrap();
        assert_eq!((made.index, &made.word), (j, &word));
        made
    }
    fn counts(&self, slot: u64, act: &Act) -> bool {
        accepted(&Standard, &self.terms.draft, &self.owners, slot, false, false, act)
    }
}

/// SHA-256, and a list of one leaf that is its own root.
struct Alone;
impl Hashes for Alone {
    fn secret(&self, secret: &Id) -> Id {
        Standard.secret(secret)
    }
    fn text(&self, text: &[u8]) -> Id {
        Standard.text(text)
    }
    fn under(&self, root: &Id, _: u64, leaf: &Id, _: &[u8]) -> bool {
        root == leaf
    }
}
/// An act for this word as `Alone` has it, whatever its length.
fn by_hand(word: Vec<u8>) -> (Owner, Act) {
    let secrets: Vec<Id> = (0..8 * word.len()).map(|p| core::array::from_fn(|i| (p >> (i % 2 * 8)) as u8)).collect();
    let others = vec![[7; 32]; secrets.len()];
    let names: Vec<Id> = secrets
        .iter()
        .enumerate()
        .flat_map(|(p, s)| {
            let own = Alone.secret(s);
            if word[p / 8] >> (p % 8) & 1 == 1 { [[7; 32], own] } else { [own, [7; 32]] }
        })
        .collect();
    let root = Alone.text(&leaf_text(&[1; 32], &[2; 32], 0, &names));
    (Owner { id: [2; 32], root }, Act { index: 0, word, shown: vec![Shown { secrets, others, path: vec![] }] })
}
fn alone(owner: &Owner, act: &Act) -> bool {
    accepted(&Alone, &[1; 32], core::slice::from_ref(owner), 0, false, false, act)
}

#[test]
fn what_a_run_opened_counts() {
    let mut w = World::new(terms(9, 2), 2);
    for (slot, attempt, payload) in [(0, 0, [0, 0]), (1, 0, [1, 128]), (2, 1, [255, 255]), (2, 0, [0x5a, 0xc3])] {
        let act = w.act(slot, attempt, &payload);
        assert!(w.counts(slot, &act));
    }
    // Without a payload it is a yes, and no more
    let mut w = World::new(terms(9, 0), 1);
    let act = w.act(1, 0, &[]);
    assert!(w.counts(1, &act));
}

#[test]
fn a_slot_acts_once() {
    let mut w = World::new(terms(9, 1), 1);
    let act = w.act(1, 0, &[3]);
    assert!(!accepted(&Standard, &w.terms.draft, &w.owners, 1, true, false, &act));
}
#[test]
fn an_index_serves_once() {
    let mut w = World::new(terms(9, 1), 1);
    let act = w.act(1, 0, &[3]);
    assert!(!accepted(&Standard, &w.terms.draft, &w.owners, 1, false, true, &act));
}

#[test]
fn a_held_back_act_fails() {
    let mut w = World::new(terms(9, 1), 2);
    let act = w.act(1, 0, &[3]);
    assert!(!w.counts(2, &act) && !w.counts(0, &act) && !w.counts(1 + (1 << 32), &act));
}

/// All owners but one agree on another word, and have only what was opened of that one's.
#[test]
fn no_owner_can_be_left_out() {
    let mut w = World::new(terms(9, 1), 2);
    let (real, other) = (w.act(1, 0, &[3]), w.act(1, 0, &[2]));
    for honest in 0..2 {
        let mut forged = other.clone();
        forged.shown[honest] = real.shown[honest].clone();
        assert!(!w.counts(1, &forged), "{honest}");
    }
}
#[test]
fn without_owners_nothing_counts() {
    let act = Act { index: 0, word: vec![0; 5], shown: vec![] };
    assert!(!accepted(&Standard, &[9; 32], &[], 0, false, false, &act));
}
#[test]
fn nothing_is_shown_beside_the_owners() {
    let mut w = World::new(terms(9, 1), 1);
    let mut act = w.act(1, 0, &[3]);
    act.shown.push(act.shown[0].clone());
    assert!(!w.counts(1, &act));
}

/// Everybody has the names. Here they stand in the place of the secrets, for a word that nobody opened.
#[test]
fn names_are_no_secrets() {
    let mut w = World::new(terms(9, 1), 1);
    let mut act = w.act(1, 0, &[3]);
    act.word[4] = 4;
    let names: Vec<[Id; 2]> = w.secrets(0, act.index).iter().map(|two| [Standard.secret(&two[0]), Standard.secret(&two[1])]).collect();
    for (p, two) in names.iter().enumerate() {
        let on = usize::from(act.word[p / 8] >> (p % 8) & 1);
        (act.shown[0].secrets[p], act.shown[0].others[p]) = (two[on], two[1 - on]);
    }
    assert!(!w.counts(1, &act));
}
/// The word is all zeros, so that whoever takes no notice of its bits takes this act, and the changed one with it.
#[test]
fn no_bit_can_be_changed() {
    let mut w = World::new(terms(9, 2), 1);
    let act = w.act(0, 0, &[0, 0]);
    for p in 32..48 {
        let mut changed = act.clone();
        changed.word[p / 8] ^= 1 << (p % 8);
        assert!(!w.counts(0, &changed), "place {p}");
    }
}
#[test]
fn a_word_is_as_long_as_its_secrets() {
    let mut w = World::new(terms(9, 1), 1);
    let act = w.act(1, 0, &[3]);
    for more in [0, 1, 255] {
        let mut longer = act.clone();
        longer.word.push(more);
        assert!(!w.counts(1, &longer));
    }
    let mut shorter = act.clone();
    shorter.word.pop();
    assert!(!w.counts(1, &shorter));
}
#[test]
fn an_act_has_one_form() {
    let mut w = World::new(terms(9, 1), 1);
    let mut act = w.act(1, 0, &[3]);
    act.shown[0].others.push([0; 32]);
    assert!(!w.counts(1, &act));
}
#[test]
fn a_word_has_a_limit() {
    for (length, good) in [(MOST_WORD, true), (MOST_WORD + 1, false)] {
        let (owner, act) = by_hand(vec![0; length]);
        assert_eq!(alone(&owner, &act), good);
    }
}
#[test]
fn a_word_has_a_slot() {
    for (length, good) in [(4, true), (3, false), (0, false)] {
        let (owner, act) = by_hand(vec![0; length]);
        assert_eq!(alone(&owner, &act), good);
    }
}

/// Somebody puts a root of one request into another.
#[test]
fn a_root_is_for_one_request() {
    let mut w = World::new(terms(9, 1), 1);
    let act = w.act(1, 0, &[3]);
    assert!(!accepted(&Standard, &[8; 32], &w.owners, 1, false, false, &act));
}
/// Somebody gives another owner's root as their own.
#[test]
fn a_root_is_for_one_owner() {
    let mut w = World::new(terms(9, 1), 1);
    let act = w.act(1, 0, &[3]);
    w.owners[0].id = [5; 32];
    assert!(!w.counts(1, &act));
}
/// `Alone` doesn't look at the index, so only the leaf has it.
#[test]
fn a_leaf_says_its_index() {
    let (owner, mut act) = by_hand(vec![0; 5]);
    act.index = 1;
    assert!(!alone(&owner, &act));
}
/// The tree has it as well.
#[test]
fn a_path_is_for_one_index() {
    let mut w = World::new(terms(9, 1), 1);
    let file = prepare(&w.terms, &[1; 32], &[101; 32]).unwrap();
    let names: Vec<Id> = file.chunks_exact(32).map(|n| n.try_into().unwrap()).collect();
    let leaves: Vec<Id> = names.chunks_exact(80).enumerate().map(|(j, of)| Standard.text(&leaf_text(&w.terms.draft, &[1; 32], j as u64, of))).collect();
    let (root, path) = (w.owners[0].root, w.act(1, 0, &[3]).shown.remove(0).path);
    assert_eq!(leaves.len(), 6);
    for (j, leaf) in leaves.iter().enumerate() {
        assert_eq!(Standard.under(&root, 2, leaf, &path), j == 2);
        assert_eq!(Standard.under(&root, j as u64, &leaves[2], &path), j == 2);
    }
    assert!(!Standard.under(&root, u64::MAX, &leaves[2], &path) && !Standard.under(&root, 2, &leaves[2], &path[1..]) && !Standard.under(&[0; 32], 2, &leaves[2], &path));
}

#[test]
fn a_run_has_its_own_index() {
    let b = Batch { first: 10, slots: 5, attempts: 3 };
    let all: Vec<Option<u64>> = (10..15).flat_map(|slot| (0..3).map(move |attempt| index(&b, slot, attempt))).collect();
    assert_eq!(all, (0..15).map(Some).collect::<Vec<_>>());
    assert_eq!([index(&b, 9, 0), index(&b, 15, 0), index(&b, 10, 3)], [None; 3]);
    assert_eq!(index(&Batch { first: 0, slots: MOST_SLOTS + 1, attempts: 1 }, 0, 0), None);
    assert_eq!(index(&Batch { first: 0, slots: 1, attempts: MOST_ATTEMPTS + 1 }, 0, 0), None);
    assert_eq!(index(&Batch { first: u64::MAX, slots: MOST_SLOTS, attempts: MOST_ATTEMPTS }, u64::MAX, 7), Some(7));
}
/// What happens when two runs have the same secrets: the two words that they opened give a third.
#[test]
fn two_words_of_one_index_give_a_third() {
    let mut w = World::new(terms(9, 1), 1);
    let (one, two) = (w.act(1, 0, &[1]), w.act(1, 0, &[2]));
    let mut mixed = two.clone();
    mixed.word[4] = 3;
    (mixed.shown[0].secrets[32], mixed.shown[0].others[32]) = (one.shown[0].secrets[32], one.shown[0].others[32]);
    assert!(w.counts(1, &mixed));
    // With an index for each attempt the same is worth nothing
    let redo = w.act(1, 1, &[1]);
    (mixed.shown[0].secrets[32], mixed.shown[0].others[32]) = (redo.shown[0].secrets[32], redo.shown[0].others[32]);
    assert!(!w.counts(1, &mixed));
}

#[test]
fn secrets_are_for_one_purpose() {
    let t = terms(9, 1);
    let of = |t: &Terms, owner: u8, seed: u8, j| inputs(t, &[owner; 32], &[seed; 32], j);
    let one = of(&t, 1, 7, 0).unwrap();
    assert_eq!(one.len(), 40 * 64);
    for other in [of(&t, 1, 7, 1), of(&t, 2, 7, 0), of(&t, 1, 8, 0), of(&terms(8, 1), 1, 7, 0)] {
        assert!(one.chunks_exact(32).zip(other.unwrap().chunks_exact(32)).all(|(a, b)| a != b));
    }
    assert!(of(&t, 1, 7, 6).is_none());
}
#[test]
fn what_nobody_makes_secrets_for() {
    let with = |first, slots, attempts, payload| Terms { draft: [9; 32], batch: Batch { first, slots, attempts }, payload }.sizes();
    let last = u64::from(u32::MAX);
    assert_eq!(with(last, 1, 8, 128), Some((8, 1_056)));
    for bad in [with(0, 0, 1, 1), with(0, 1, 0, 1), with(0, MOST_SLOTS + 1, 1, 1), with(0, 1, 9, 1), with(0, 1, 1, 129), with(last, 2, 1, 1), with(u64::MAX, 2, 1, 1)] {
        assert_eq!(bad, None);
    }
}
#[test]
fn a_place_has_two_names() {
    let t = terms(9, 1);
    let mut file = prepare(&t, &[1; 32], &[7; 32]).unwrap();
    assert!(Names::read(&t, &[1; 32], &file).is_some());
    assert!(Names::read(&t, &[1; 32], &file[32..]).is_none());
    file.copy_within(64..96, 96);
    assert!(Names::read(&t, &[1; 32], &file).is_none());
}
#[test]
fn what_was_opened_has_to_fit() {
    let mut w = World::new(terms(9, 1), 2);
    let (a, b) = (w.opens(0, 2, &[1, 0, 0, 0, 3]), w.opens(1, 2, &[1, 0, 0, 0, 3]));
    assert!(act(&mut w.names, 2, &[a.clone(), b.clone()]).unwrap().is_some());
    let other = w.opens(1, 2, &[1, 0, 0, 0, 2]);
    assert!(act(&mut w.names, 2, &[a.clone(), other]).is_err());
    assert!(act(&mut w.names, 3, &[a.clone(), b.clone()]).is_err());
    assert!(act(&mut w.names, 6, &[a.clone(), b.clone()]).is_err());
    assert!(act(&mut w.names, 2, &[a.clone(), b[1..].to_vec()]).is_err());
    assert!(act(&mut w.names, 2, &[a]).is_err());
    assert_eq!(act(&mut w.names, 2, &[vec![[0; 32]; 40], vec![[0; 32]; 40]]), Ok(None));
}

// ---- The circuit ----

/// Inputs `x`, `y` of 32 bits, `z` of 8, and whether to act. Gives `x`, then whether, and as payload `x + y` as a word and `z` as bits.
fn sums() -> Circuit {
    Circuit {
        inputs: vec![32, 32, 8, 1],
        gates: vec![Gate::Lin { k: 32, add: 0, of: vec![(1, 0), (1, 1)] }],
        outputs: vec![(32, vec![0]), (1, vec![10]), (32, vec![11]), (8, (2..10).collect())],
    }
}
/// The circuit's own inputs, and what both owners deal for this run.
fn dealt(w: &World, own: [u64; 4], j: u64) -> Vec<u64> {
    let mut all = own.to_vec();
    (0..2).for_each(|o| all.extend(inputs(&w.terms, &w.owners[o].id, &[101 + o as u8; 32], j).unwrap()));
    all
}
const OWN: [u64; 4] = [0xffff_fff0, 0x1234, 0xa5, 1];
const PAYLOAD: [u8; 5] = [0x24, 0x12, 0, 0, 0xa5];

#[test]
fn the_circuit_gives_the_secrets_of_its_word() {
    let mut w = World::new(terms(9, 5), 2);
    for (slot, attempt) in [(0, 0), (1, 1), (2, 0)] {
        let j = index(&w.terms.batch, slot, attempt).unwrap();
        let circuit = with_secrets(&sums(), 1, &w.terms, 2, slot).unwrap();
        let outputs = circuit.eval(&dealt(&w, OWN, j)).unwrap();
        assert_eq!(outputs[0], OWN[0]);
        let made = act(&mut w.names, j, &opened(&w.terms, 2, &outputs[1..]).unwrap()).unwrap().unwrap();
        assert_eq!(made, w.act(slot, attempt, &PAYLOAD));
        assert!(w.counts(slot, &made));
    }
}
#[test]
fn nothing_to_do_opens_nothing() {
    let mut w = World::new(terms(9, 5), 2);
    let circuit = with_secrets(&sums(), 1, &w.terms, 2, 1).unwrap();
    let outputs = circuit.eval(&dealt(&w, [OWN[0], OWN[1], OWN[2], 0], 2)).unwrap();
    assert!(outputs[1..].iter().all(|b| *b == 0));
    assert_eq!(act(&mut w.names, 2, &opened(&w.terms, 2, &outputs[1..]).unwrap()), Ok(None));
}
/// A program that says it in a word of 32 bits says it by the lowest.
#[test]
fn whether_may_be_a_word() {
    let w = World::new(terms(9, 0), 2);
    for (whether, acts) in [(1, true), (2, false)] {
        let circuit = Circuit { inputs: vec![32], gates: vec![], outputs: vec![(32, vec![0])] };
        let circuit = with_secrets(&circuit, 0, &w.terms, 2, 0).unwrap();
        let all = [vec![whether], dealt(&w, OWN, 0)[4..].to_vec()].concat();
        assert_eq!(circuit.eval(&all).unwrap().iter().any(|b| *b != 0), acts);
    }
}
#[test]
fn circuits_that_get_no_secrets() {
    let t = terms(9, 5);
    assert!(with_secrets(&sums(), 1, &t, 2, 2).is_ok());
    for (from, t, owners, slot) in [(1, t.clone(), 2, 3), (1, t.clone(), 0, 0), (1, t.clone(), 17, 0), (4, t.clone(), 1, 0), (5, t.clone(), 1, 0), (0, t, 1, 0), (1, terms(9, 4), 1, 0)] {
        assert!(with_secrets(&sums(), from, &t, owners, slot).is_err());
    }
    assert!(opened(&terms(9, 0), 1, &[0; 1_023]).is_none() && opened(&terms(9, 0), 1, &[256; 1_024]).is_none());
}

/// Numbers that are different each time and the same in each run (splitmix64). Not for secrets.
struct Made(u64);
impl Made {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn key(&mut self) -> Id {
        let mut k = [0; 32];
        k.chunks_exact_mut(8).for_each(|c| c.copy_from_slice(&self.next().to_le_bytes()));
        k
    }
}
/// The engine itself, with three seats.
fn by_three(circuit: &Circuit, values: &[u64]) -> Vec<u64> {
    let mut m = Made(1);
    let mut shares = [0; 3].map(|_| Shares { words: Vec::new(), bits: Vec::new() });
    for (n, width) in values.iter().zip(&circuit.inputs) {
        if matches!(width, 32 | 64) {
            let (a, b) = (m.next(), m.next());
            let parts = [a, b, n.wrapping_sub(a).wrapping_sub(b)];
            (0..3).for_each(|i| shares[i].words.push(Pair { own: parts[i], next: parts[(i + 1) % 3] }));
        } else {
            for bit in 0..*width {
                let r = m.next() as u8;
                let (a, b) = (r & 1, r >> 1 & 1);
                let parts = [a, b, (n >> bit & 1) as u8 ^ a ^ b];
                (0..3).for_each(|i| shares[i].bits.push(parts[i] | parts[(i + 1) % 3] << 1));
            }
        }
    }
    let context = m.key();
    let mut seats: Vec<Seat<Pair<u64>>> =
        shares.into_iter().enumerate().map(|(place, s)| Seat::three(&Run { circuit, place, context, seed: m.key() }, s).unwrap()).collect();
    let mut inboxes = vec![vec![Vec::new(); 3]; 3];
    loop {
        let mut done = Vec::new();
        let mut next = vec![vec![Vec::new(); 3]; 3];
        for (from, (seat, inbox)) in seats.iter_mut().zip(inboxes).enumerate() {
            match seat.step(inbox) {
                Step::Send(out) => out.into_iter().enumerate().for_each(|(to, message)| next[to][from] = message),
                Step::Done(shares) => done.push(shares),
                Step::Stopped(why) => panic!("seat {from} stopped: {why:?}"),
            }
        }
        if let Ok(all) = <[Shares<Pair<u64>>; 3]>::try_from(done) {
            return open_three(circuit, &all).unwrap();
        }
        inboxes = next;
    }
}
#[test]
fn three_seats_open_an_act_that_counts() {
    let mut w = World::new(terms(9, 5), 2);
    let circuit = with_secrets(&sums(), 1, &w.terms, 2, 1).unwrap();
    let outputs = by_three(&circuit, &dealt(&w, OWN, 2));
    let made = act(&mut w.names, 2, &opened(&w.terms, 2, &outputs[1..]).unwrap()).unwrap().unwrap();
    assert_eq!(made.word, [&[1, 0, 0, 0][..], &PAYLOAD].concat());
    assert!(w.counts(1, &made) && !w.counts(2, &made));
}
