//! Against `ref/vectors.json`, which `ref/shares.py` makes and which shares no code with this crate. And what is not proved: both sharings from beginning to end, each way
//! in which a dealer, a seat or a holder can be wrong, and the bytes.
#![cfg(all(feature = "dealing", feature = "tower"))]
use chronolog_shares::dealing::*;
use chronolog_shares::rep3::{self, Pair};
use chronolog_shares::ring::{self, Elem};
use chronolog_shares::shamir;
use chronolog_shares::tower::{self, Big};
use chronolog_shares::word::{Bits, Word};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../ref/vectors.json")).unwrap()
}
fn list(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap()
}
fn number(v: &Value) -> u128 {
    u128::from_str_radix(v.as_str().unwrap(), 16).unwrap()
}
fn word(v: &Value) -> u64 {
    number(v).try_into().unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}
fn key(v: &Value) -> Key {
    bytes(v).try_into().unwrap()
}
fn elem_by<W>(v: &Value, f: impl Fn(&Value) -> W) -> Elem<W> {
    let c: Vec<W> = list(v).iter().map(f).collect();
    let [c0, c1, c2, c3, c4]: [W; 5] = c.try_into().ok().unwrap();
    Elem { c0, c1, c2, c3, c4 }
}
fn elem(v: &Value) -> Elem<u64> {
    elem_by(v, word)
}
fn elems(v: &Value) -> Vec<Elem<u64>> {
    list(v).iter().map(elem).collect()
}
#[track_caller]
fn alike<W: Word>(a: &Elem<W>, b: &Elem<W>) {
    assert!(ring::same(a, b));
}
#[track_caller]
fn all_alike(a: &[Elem<u64>], b: &[Elem<u64>]) {
    assert_eq!(share_bytes(a), share_bytes(b));
}

/// Numbers that are different each time and the same in each run.
struct Made(u64);
impl Made {
    fn key(&mut self) -> Key {
        self.0 += 1;
        let mut k = [7u8; 32];
        k[..8].copy_from_slice(&self.0.to_le_bytes());
        k
    }
    fn elems<W: Lane>(&mut self, n: usize) -> Vec<Elem<W>> {
        seeded(&self.key(), n).unwrap()
    }
}

#[test]
fn products_and_inverses() {
    let v = vectors();
    for c in list(&v["mul64"]) {
        alike(&ring::mul(&elem(&c["a"]), &elem(&c["b"])), &elem(&c["ab"]));
    }
    for c in list(&v["mul128"]) {
        alike(&ring::mul(&elem_by(&c["a"], number), &elem_by(&c["b"], number)), &elem_by(&c["ab"], number));
    }
    for c in list(&v["mulBits"]) {
        let bits = |v| elem_by(v, |x| Bits { lanes: word(x) });
        alike(&ring::mul(&bits(&c["a"]), &bits(&c["b"])), &bits(&c["ab"]));
    }
    for c in list(&v["inverse64"]) {
        alike(&ring::inverse(&elem(&c["a"])), &elem(&c["y"]));
    }
    for c in list(&v["mul45"]) {
        let big = |v: &Value| Big { parts: <[Elem<u64>; 9]>::try_from(elems(v)).ok().unwrap() };
        let ab = tower::mul(&big(&c["a"]), &big(&c["b"]));
        all_alike(&ab.parts, &elems(&c["ab"]));
    }
}

#[test]
fn the_small_ring_lies_in_the_large_one() {
    let mut m = Made(10);
    let e = m.elems::<u64>(20);
    let (a, b) = (e[0], e[1]);
    all_alike(&tower::mul(&tower::embed(&a), &tower::embed(&b)).parts, &tower::embed(&ring::mul(&a, &b)).parts);
    let c = Big { parts: e[2..11].to_vec().try_into().ok().unwrap() };
    let d = Big { parts: e[11..20].to_vec().try_into().ok().unwrap() };
    all_alike(&tower::scale(&c, &a).parts, &tower::mul(&c, &tower::embed(&a)).parts);
    let (left, right) = (tower::mul(&c, &tower::plus(&c, &d)), tower::plus(&tower::mul(&c, &c), &tower::mul(&c, &d)));
    all_alike(&left.parts, &right.parts);
    all_alike(&tower::minus(&left, &right).parts, &tower::embed(&ring::zero()).parts);
}

/// A word's share taken modulo 2 is a share of its lowest bit (§5.3 (3)).
#[test]
fn modulo_two_the_words_are_bits() {
    let mut m = Made(20);
    let e = m.elems::<u64>(2);
    let low = |e: &Elem<u64>| Elem { c0: e.c0 & 1, c1: e.c1 & 1, c2: e.c2 & 1, c3: e.c3 & 1, c4: e.c4 & 1 };
    let bits = |e: &Elem<u64>| Elem { c0: Bits { lanes: e.c0 & 1 }, c1: Bits { lanes: e.c1 & 1 }, c2: Bits { lanes: e.c2 & 1 }, c3: Bits { lanes: e.c3 & 1 }, c4: Bits { lanes: e.c4 & 1 } };
    alike(&bits(&ring::mul(&e[0], &e[1])), &ring::mul(&bits(&low(&e[0])), &bits(&low(&e[1]))));
}

#[test]
fn every_two_points_differ_by_a_unit() {
    for i in 0..32 {
        for j in (0..32).filter(|&j| j != i) {
            let d = ring::sub(&ring::point::<u128>(i), &ring::point(j));
            alike(&ring::mul(&d, &ring::inverse(&d)), &ring::one());
            let d = ring::sub(&ring::point::<Bits>(i), &ring::point(j));
            alike(&ring::mul(&d, &ring::inverse(&d)), &ring::one());
        }
    }
}

#[test]
fn weights_and_what_has_none() {
    for c in list(&vectors()["weights64"]) {
        let seats: Vec<u8> = list(&c["seats"]).iter().map(|s| word(s) as u8).collect();
        all_alike(&shamir::weights(&seats, seats.len(), word(&c["x"]) as u8).unwrap(), &elems(&c["w"]));
    }
    assert!(shamir::weights::<u64>(&[1, 2, 1], 3, 0).is_none());
    assert!(shamir::weights::<u64>(&[1, 2, 1], 2, 0).is_some());
    assert!(shamir::weights::<u64>(&[1, 32], 2, 0).is_none());
    assert!(shamir::weights::<u64>(&[1, 2], 2, 32).is_none());
    assert!(shamir::weights::<u64>(&[1, 2], 3, 0).is_none());
}

#[test]
fn dealing_and_opening() {
    for c in list(&vectors()["deal64"]) {
        let (t, n) = (word(&c["t"]) as u8, word(&c["n"]) as u8);
        let (values, shares) = (elems(&c["values"]), elems(&c["shares"]));
        let rows = dealing_rows(t, n).unwrap();
        all_alike(&deal(&rows, &values).unwrap(), &shares[t as usize..]);
        all_alike(&values[1..], &shares[..t as usize]);
        // From the last t + 1, from all, and not with one that is wrong
        let last: Vec<u8> = (n - t..=n).rev().collect();
        let theirs: Vec<_> = last.iter().map(|&s| shares[s as usize - 1]).collect();
        alike(&Opener::new(&last, t).unwrap().open(&theirs).unwrap(), &values[0]);
        let all: Vec<u8> = (1..=n).collect();
        let opener = Opener::new(&all, t).unwrap();
        alike(&opener.open(&shares).unwrap(), &values[0]);
        for k in 0..n as usize {
            let mut wrong = shares.clone();
            wrong[k].c3 ^= 1 << 63;
            assert!(opener.open(&wrong).is_none());
        }
        assert!(opener.open(&shares[1..]).is_none());
    }
    assert!(Opener::<u64>::new(&[0, 1, 2], 1).is_none());
    assert!(Opener::<u64>::new(&[1, 2], 2).is_none());
    assert!(dealing_rows::<u64>(3, 3).is_none() && dealing_rows::<u64>(3, 32).is_none());
}

#[test]
fn resharing() {
    let v = &vectors()["reshare64"];
    let dealt: Vec<Vec<_>> = list(&v["dealt"]).iter().map(|d| deal(&dealing_rows(2, 5).unwrap(), &elems(d)).unwrap()).collect();
    let dealers: Vec<_> = list(&v["dealt"]).iter().map(elems).collect();
    let renewal = Renewal::new(&[1, 2, 3, 4, 5], 2).unwrap();
    let to = |seat: usize| -> Vec<Elem<u64>> { (0..5).map(|h| if seat <= 2 { dealers[h][seat] } else { dealt[h][seat - 3] }).collect() };
    let new: Vec<_> = (1..=5).map(|s| renewal.share(&to(s)).unwrap()).collect();
    all_alike(&new, &elems(&v["new"]));
    let opener = Opener::new(&[1, 2, 3, 4, 5], 2).unwrap();
    let hidden = elems(&v["old"]["values"])[0];
    alike(&opener.open(&new).unwrap(), &hidden);
    // What is over is 0. If a holder deals another number it isn't, though the new shares still fit together
    let over = |to: &dyn Fn(usize) -> Vec<Elem<u64>>| -> Vec<Elem<u64>> {
        let at: Vec<Vec<_>> = (1..=5).map(|s| renewal.excesses(&to(s)).unwrap()).collect();
        (0..2).map(|k| opener.open(&at.iter().map(|e| e[k]).collect::<Vec<_>>()).unwrap()).collect()
    };
    all_alike(&over(&to), &[ring::zero(), ring::zero()]);
    for liar in 0..5 {
        let lied = |seat: usize| {
            let mut d = to(seat);
            d[liar] = ring::add(&d[liar], &ring::one());
            d
        };
        assert!(over(&lied).iter().any(|e| !ring::same(e, &ring::zero())));
    }
    assert!(renewal.share(&to(1)[1..]).is_none());
    assert!(Renewal::<u64>::new(&[1, 2, 3, 4], 2).is_none());
}

#[test]
fn lines_of_a_check() {
    let v = &vectors()["check64"];
    let picked = picks(&key(&v["closing"]), &key(&v["dealing"]), 10);
    assert_eq!(picked, list(&v["picks"]).iter().map(word).collect::<Vec<_>>());
    let (shares, covers) = (elems(&v["shares"]), elems(&v["covers"]));
    all_alike(&lines(&picked, &shares, &covers).unwrap(), &elems(&v["lines"]));
    assert!(lines(&picked, &shares[1..], &covers).is_none());
    assert!(lines(&picked, &shares, &covers[1..]).is_none());
}

/// A dealing of `count` words and 64 covers to 7 seats, of which any 4 open. `each` may spoil what is dealt: (number, seat, share).
fn checked<W: Lane>(count: usize, secret: impl Fn(usize, Elem<W>) -> Elem<W>, spoil: impl Fn(usize, usize, Elem<W>) -> Elem<W>, closing: u64) -> bool {
    let mut m = Made(1000);
    let rows = dealing_rows(3, 7).unwrap();
    let mut seats = vec![Vec::new(); 7];
    for l in 0..count + LINES {
        let mut values = m.elems::<W>(4);
        values[0] = secret(l, ring::embed(values[0].c0));
        let shares = [&values[1..], &deal(&rows, &values).unwrap()].concat();
        for (s, share) in shares.iter().enumerate() {
            seats[s].push(spoil(l, s, *share));
        }
    }
    let picked = picks(&Made(closing).key(), &m.key(), count);
    let opener = Opener::new(&[1, 2, 3, 4, 5, 6, 7], 3).unwrap();
    right(&opener, &seats.iter().map(|s| lines(&picked, &s[..count], &s[count..]).unwrap()).collect::<Vec<_>>())
}

#[test]
fn a_wrong_dealing_is_found() {
    fn same<W>(_: usize, e: Elem<W>) -> Elem<W> {
        e
    }
    fn whole<W>(_: usize, _: usize, e: Elem<W>) -> Elem<W> {
        e
    }
    for closing in 0..8 {
        assert!(checked::<u64>(9, same, whole, closing));
        assert!(checked::<Bits>(9, same, whole, closing));
        // One bit of one share of one word, the highest too, which a check modulo a smaller power would miss
        assert!(!checked::<u64>(9, same, |l, s, mut e| { if (l, s) == (4, 6) { e.c2 ^= 1 << 63 } e }, closing));
        assert!(!checked::<Bits>(9, same, |l, s, mut e| { if (l, s) == (8, 0) { e.c0.lanes ^= 1 << 17 } e }, closing));
        // A hidden element that is no word
        assert!(!checked::<u64>(9, |l, mut e| { if l == 2 { e.c1 = 1 << 63 } e }, whole, closing));
        // A wrong cover is found as well
        assert!(!checked::<u64>(9, same, |l, s, mut e| { if (l, s) == (9 + 63, 3) { e.c4 ^= 1 } e }, closing));
    }
}

#[test]
fn nothing_over_asks_for_zero() {
    let opener = Opener::new(&[1, 2, 3], 1).unwrap();
    let constant = |w: u64| vec![vec![ring::embed(w); LINES]; 3];
    assert!(nothing_over(&opener, &constant(0)) && right(&opener, &constant(0)));
    assert!(!nothing_over(&opener, &constant(5)) && right(&opener, &constant(5)));
    assert!(!right(&opener, &constant(5)[1..]));
    assert!(!right(&opener, &[vec![], vec![], vec![]]));
}

#[test]
fn seeds_and_bytes() {
    let v = &vectors()["seeded"];
    let shares = elems(&v["shares"]);
    all_alike(&seeded(&key(&v["seed"]), shares.len()).unwrap(), &shares);
    let raw = share_bytes(&shares);
    assert_eq!(raw.len(), shares.len() * SHARE_BYTES);
    all_alike(&read_shares(&raw).unwrap(), &shares);
    assert!(read_shares::<u64>(&raw[1..]).is_none());
}

fn split() -> (Dealing, [Key; 3], Part, Vec<u8>) {
    let v = &vectors()["split"];
    let keys = [0usize, 1, 2].map(|i| key(&v["keys"][i]));
    let hidden = Part { words: list(&v["words"]).iter().map(word).collect(), bits: list(&v["bits"]).iter().map(|b| Bits { lanes: word(b) }).collect() };
    let draft = key(&v["draft"]);
    let plain = Part::rest(&hidden, &keys[0], &keys[1]).unwrap().bytes();
    let dealing = Dealing {
        draft,
        owner: key(&v["owner"]),
        attempt: 3,
        words: hidden.words.len() as u32,
        bits: hidden.bits.len() as u32,
        names: [0usize, 1, 2].map(|i| part_name(&draft, i as u8 + 1, &keys[i])),
        boxes: [0xb0, 0xb1, 0xb2].map(|b| [b; BOX_BYTES]),
        body: [&plain[..], &[0xee; 16]].concat(),
    };
    (dealing, keys, hidden, plain)
}

#[test]
fn the_dealing_among_three_as_bytes() {
    let v = &vectors()["split"];
    let (d, keys, _, plain) = split();
    assert_eq!(plain, bytes(&v["rest"]));
    for i in 0..3 {
        assert_eq!(d.names[i], key(&v["names"][i]));
    }
    assert_eq!(body_key(&keys[2]), key(&v["bodyKey"]));
    let all = d.bytes().unwrap();
    assert_eq!(all.len() as u64, word(&v["length"]));
    use sha2::Digest;
    assert_eq!(sha2::Sha256::digest(&all).to_vec(), bytes(&v["bytes"]));
    assert_eq!(Dealing::read(&all).unwrap().bytes().unwrap(), all);
    assert!(Dealing::read(&all[..all.len() - 1]).is_none());
    assert!(Dealing::read(&[&all[..], &[0]].concat()).is_none());
    for at in [0, 25, 26] {
        let mut other = all.clone();
        other[at] ^= 1;
        assert!(Dealing::read(&other).is_none());
    }
    // A size that no memory holds
    let mut big = all.clone();
    big[27 + 68..27 + 76].fill(0xff);
    assert!(Dealing::read(&big).is_none());
    assert_eq!(Dealing::box_bound(&d.draft, &d.owner, 3, 2).len(), 69);
}

#[test]
fn three_seats_hold_one_dealing() {
    let (d, k, hidden, plain) = split();
    // In place of AES-GCM: the body opens under its own key alone
    let open = |key: &Key| (*key == body_key(&k[2])).then(|| plain.clone());
    let held: Vec<Pair<Part>> = (0..3).map(|i| d.held(i as u8 + 1, &k[i], &k[(i + 1) % 3], open).unwrap()).collect();
    for w in 0..hidden.words.len() {
        let pair = |s: usize| Pair { own: held[s].own.words[w], next: held[s].next.words[w] };
        assert_eq!(rep3::opened(&pair(0), &pair(1), &pair(2)), Some(hidden.words[w]));
        let mut lie = pair(1);
        lie.own ^= 1;
        assert_eq!(rep3::opened(&pair(0), &lie, &pair(2)), None);
        let mut lie = pair(1);
        lie.next ^= 1 << 63;
        assert_eq!(rep3::opened(&pair(0), &lie, &pair(2)), None);
    }
    for b in 0..hidden.bits.len() {
        let pair = |s: usize| Pair { own: held[s].own.bits[b], next: held[s].next.bits[b] };
        assert_eq!(rep3::opened(&pair(0), &pair(1), &pair(2)).unwrap().lanes, hidden.bits[b].lanes);
    }
    // Another key than the named one, the right keys in the wrong places, no such seat, a body that doesn't open
    assert!(d.held(1, &k[0], &k[2], open).is_none());
    assert!(d.held(1, &k[1], &k[0], open).is_none());
    assert!(d.held(0, &k[2], &k[0], open).is_none());
    assert!(d.held(4, &k[0], &k[1], open).is_none());
    assert!(d.held(2, &k[1], &k[2], |_| None).is_none());
}
