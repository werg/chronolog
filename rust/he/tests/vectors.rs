//! The crate against `ref/vectors.json`, byte for byte (docs/HOMOMORPHIC.md §16.1). The file is made by the reference in `ref/`, which was written
//! from the text alone; `ref/README.md` says what stands where.
//!
//! **Nothing in the file goes unread.** `At` keeps which fields of an object were used, and fails when it is dropped with one left. What the crate
//! cannot reproduce is named with `unchecked` and the reason.
//!
//! A failure names section, case and field: `b12_n4.ops[3].out.bytes`. Long byte strings are in the file by their hash alone. To see which byte
//! differs, make a file with all of them and name it:
//!
//! ```sh
//! python3 ref/vectors.py --full --out /tmp/full.json && HE_VECTORS=/tmp/full.json cargo test --test vectors
//! ```

mod bgv_common;

use bgv_common::measure;
use chronolog_he::bgv::*;
use chronolog_he::ceremony::*;
use chronolog_he::circuit::{eval, Begins, Input, Inputs, Job, JobHeader, JobOutput, Op, Operand, OutputHeader, Source};
use chronolog_he::codec::*;
use chronolog_he::committee::Committee;
use chronolog_he::content::content_name;
use chronolog_he::hash::{h, prf, prf_xof, tag_key, xof, Xof};
use chronolog_he::lkem::*;
use chronolog_he::matching::{self, MatchAnswer, MatchQuery, MatchShape, MatchTally};
use chronolog_he::params::{params, Set};
use chronolog_he::pred::{holds, Predicate};
use chronolog_he::records::*;
use chronolog_he::ring::{intt, modulus, ntt, pack, pack_words, pointwise, primes, unpack_words, Poly};
use chronolog_he::rkg::*;
use chronolog_he::sample::*;
use chronolog_he::seal::{context, seal_statement, statement};
use chronolog_he::HeError;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fmt::Display;
use std::str::FromStr;
use std::sync::OnceLock;

// ---------------------------------------------------------------------------------------------------------------------------------------
// Reading the file

const SECTIONS: [&str; 24] = [
    "params", "hash", "samplers", "ntt", "pack", "committee", "turns", "ceremony", "box", "windows", "lkem", "bounds", "deltas", "b12_n4", "b12_n7", "b13_n4",
    "single", "predicates", "seal", "reseal", "content", "job", "records", "matching",
];

fn vectors() -> &'static Value {
    static FILE: OnceLock<Value> = OnceLock::new();
    FILE.get_or_init(|| {
        let path = std::env::var("HE_VECTORS").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/ref/vectors.json").into());
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}. `python3 ref/vectors.py` makes it"));
        let all: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(all["format"], "chronolog-he-vectors/8", "{path}: another format");
        assert_eq!(all["toy"], false, "{path}: these are of toy rings and no vectors");
        all
    })
}
fn section(name: &str) -> At {
    assert!(SECTIONS.contains(&name), "{name} is missing in SECTIONS");
    At::new(vectors().get(name).unwrap_or_else(|| panic!("there is no section {name}")), name.into())
}

/// A value in the file, and where it is.
struct At {
    v: &'static Value,
    path: String,
    seen: RefCell<BTreeSet<String>>,
}
impl Drop for At {
    fn drop(&mut self) {
        if let (Value::Object(fields), false) = (self.v, std::thread::panicking()) {
            let left: Vec<_> = fields.keys().filter(|k| !self.seen.borrow().contains(*k)).collect();
            assert!(left.is_empty(), "{}: nothing checks the fields {left:?}", self.path);
        }
    }
}
impl At {
    fn new(v: &'static Value, path: String) -> Self {
        At { v, path, seen: RefCell::default() }
    }
    #[track_caller]
    fn fail(&self, why: impl Display) -> ! {
        panic!("{}: {why}", self.path)
    }

    // Going down
    #[track_caller]
    fn at(&self, key: &str) -> At {
        self.seen.borrow_mut().insert(key.into());
        At::new(self.v.get(key).unwrap_or_else(|| self.fail(format_args!("has no field {key}"))), format!("{}.{key}", self.path))
    }
    /// A field that the crate has nothing for, or that only says something to people.
    #[track_caller]
    fn unchecked(&self, key: &str, _why: &str) {
        self.at(key).seen.borrow_mut().extend(self.v[key].as_object().into_iter().flat_map(|o| o.keys().cloned()));
    }
    /// Every field of an object whose keys are data.
    #[track_caller]
    fn entries(&self) -> Vec<(String, At)> {
        let Some(o) = self.v.as_object() else { self.fail("is no object") };
        o.keys().map(|k| (k.clone(), self.at(k))).collect()
    }
    #[track_caller]
    fn items(&self) -> Vec<At> {
        let Some(a) = self.v.as_array() else { self.fail("is no list") };
        a.iter().enumerate().map(|(i, v)| At::new(v, format!("{}[{i}]", self.path))).collect()
    }
    /// The items, which must be as many.
    #[track_caller]
    fn each(&self, count: usize) -> Vec<At> {
        let have = self.v.as_array().map_or(0, Vec::len);
        if have != count {
            self.fail(format_args!("the crate has {count} items, the reference {have}"));
        }
        self.items()
    }

    // Reading
    fn shown(&self) -> String {
        self.v.as_str().map_or_else(|| self.v.to_string(), String::from)
    }
    #[track_caller]
    fn num<T: FromStr>(&self) -> T {
        self.shown().parse().unwrap_or_else(|_| self.fail(format_args!("{} is not what was expected here", self.shown())))
    }
    #[track_caller]
    fn nums<T: FromStr>(&self) -> Vec<T> {
        self.items().iter().map(|x| x.num()).collect()
    }
    #[track_caller]
    fn text(&self) -> &'static str {
        self.v.as_str().unwrap_or_else(|| self.fail("is no text"))
    }
    #[track_caller]
    fn flag(&self) -> bool {
        self.v.as_bool().unwrap_or_else(|| self.fail("is neither true nor false"))
    }
    #[track_caller]
    fn set(&self) -> Set {
        Set::from_name(self.text()).unwrap_or_else(|_| self.fail("is no parameter set"))
    }
    #[track_caller]
    fn hex(&self) -> Vec<u8> {
        unhex(self.text()).unwrap_or_else(|| self.fail("is no hex"))
    }
    #[track_caller]
    fn fixed<const N: usize>(&self) -> [u8; N] {
        self.hex().try_into().unwrap_or_else(|b: Vec<u8>| self.fail(format_args!("has {} bytes, not {N}", b.len())))
    }
    #[track_caller]
    fn fixed_list<const N: usize>(&self) -> Vec<[u8; N]> {
        self.items().iter().map(|x| x.fixed()).collect()
    }
    /// `[[index, value], …]`.
    #[track_caller]
    fn sparse(&self) -> Vec<(usize, i32)> {
        self.items().iter().map(|p| { let p = p.each(2); (p[0].num(), p[1].num()) }).collect()
    }

    // Comparing
    /// A number, a text, or true or false. Numbers are compared as they are written, so none is too long.
    #[track_caller]
    fn is(&self, got: impl Display) {
        if got.to_string() != self.shown() {
            self.fail(format_args!("the crate gives {got}, the reference {}", self.shown()));
        }
    }
    #[track_caller]
    fn is_list<T: Display>(&self, got: &[T]) {
        self.each(got.len()).iter().zip(got).for_each(|(x, got)| x.is(got));
    }
    /// Lists of `width` numbers each.
    #[track_caller]
    fn is_rows<T: Display>(&self, got: &[T], width: usize) {
        self.each(got.len() / width).iter().zip(got.chunks(width)).for_each(|(x, got)| x.is_list(got));
    }
    /// Bytes, whether whole or as `{len, sha256, head}`.
    #[track_caller]
    fn is_bytes(&self, got: &[u8]) {
        if self.v.is_object() {
            self.at("len").is(got.len());
            self.at("head").is_bytes(&got[..got.len().min(32)]);
            let (got, want) = (hex(&Sha256::digest(got)), self.at("sha256").shown());
            if got != want {
                self.fail(format_args!("length and the first 32 bytes agree, but the SHA-256 of the crate's bytes is {got}, of the reference's {want}"));
            }
            return;
        }
        let want = self.hex();
        if want != got {
            let at = want.iter().zip(got).position(|(a, b)| a != b).unwrap_or(want.len().min(got.len()));
            let near = |b: &[u8]| hex(&b[at.min(b.len())..(at + 16).min(b.len())]);
            let (a, b) = (near(got), near(&want));
            self.fail(format_args!("differs from byte {at} on: the crate has {a}… ({} bytes), the reference {b}… ({} bytes)", got.len(), want.len()));
        }
    }
    #[track_caller]
    fn is_all_bytes<B: AsRef<[u8]>>(&self, got: &[B]) {
        self.each(got.len()).iter().zip(got).for_each(|(x, got)| x.is_bytes(got.as_ref()));
    }
    #[track_caller]
    fn holds(&self, good: bool, otherwise: &str) {
        if !good {
            self.fail(otherwise);
        }
    }
    /// The bytes of a record, which the crate also reads back as the same.
    #[track_caller]
    fn is_record<R: Record + PartialEq>(&self, r: &R) {
        let bytes = r.encode();
        self.is_bytes(&bytes);
        self.holds(R::decode(&bytes).ok().as_ref() == Some(r), "the crate does not read its own bytes back as the same record");
    }
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// What the reference starts from

/// Its `seed(name)`, from which all its inputs are.
fn seed(name: &str) -> [u8; 32] {
    Sha256::digest([b"chronolog-he-ref/v1/", name.as_bytes()].concat()).into()
}
fn scope() -> Scope {
    Scope { domain: domain_id(&seed("log"), "team"), topic: "team/votes".into(), program: seed("program") }
}
/// Of the epoch of `n` seats that a key or label is asked for in.
fn eid_for(n: u8) -> [u8; 32] {
    if n == 4 { epoch().eid } else { seed(&format!("eid/{n}")) }
}
fn key_request(eid: [u8; 32], set: Set, dmax: u32, name: &str) -> KeyRequest {
    KeyRequest { eid, set, scope: scope(), nonce: seed(&format!("nonce/{name}")), dmax, jobs: 1, life: 7 * DAY_MS, min_contributions: 1 }
}
fn label_request(eid: [u8; 32], label: &[u8]) -> LabelRequest {
    LabelRequest { eid, scope: scope(), label: label.to_vec(), cond: Condition::Final { domain: scope().domain, at: 1_767_225_600_000 } }
}
/// Its epoch of four seats, number 7.
struct Epoch {
    seats: Vec<Seat>,
    dk_seeds: Vec<[u8; 64]>,
    digest: [u8; 32],
    eid: [u8; 32],
    seeds: Vec<[u8; 32]>,
}
fn epoch() -> Epoch {
    let mut keys: Vec<([u8; 32], [u8; 64])> = (0..4)
        .map(|i| (seed(&format!("seat-id/{i}")), [seed(&format!("dk-d/{i}")), seed(&format!("dk-z/{i}"))].concat().try_into().unwrap()))
        .collect();
    keys.sort();
    let seats: Vec<Seat> = keys.iter().map(|(id, dk)| Seat { id: *id, ek: ek_from_seed(dk) }).collect();
    let digest = roster_digest(1, &seats);
    Epoch { seats, dk_seeds: keys.iter().map(|k| k.1).collect(), digest, eid: eid(&domain_id(&seed("log"), "he"), 7, &digest), seeds: subset_seeds(4, 4) }
}
fn subset_seeds(n: u8, subsets: u32) -> Vec<[u8; 32]> {
    (0..subsets).map(|r| seed(&format!("seed/{n}/{r}"))).collect()
}

fn i8s(v: &[i8]) -> Vec<u8> {
    v.iter().map(|x| *x as u8).collect()
}
fn plain(set: Set, t: u64, m: &[(usize, i32)]) -> Plaintext {
    let mut c = vec![0; params(set).n];
    m.iter().for_each(|(i, x)| c[*i] = *x);
    Plaintext::new(set, t, &c).expect("the reference's plaintext is in range")
}
fn predicate(p: &At) -> Predicate {
    match p.at("kind").text() {
        "range" => Predicate::Range { lo: p.at("lo").num(), hi: p.at("hi").num(), count: p.at("count").num() },
        "choose" => Predicate::Choose { k: p.at("k").num(), w: p.at("w").num(), least: p.at("least").num(), most: p.at("most").num() },
        "monotone" => Predicate::Monotone {
            levels: p.at("levels").num(),
            limbs: p.at("limbs").num(),
            bits: p.at("bits").num(),
            most: p.at("most").num(),
            first: p.at("first").num(),
            step: p.at("step").num(),
            scale: p.at("scale").num(),
            budget: p.at("budget").num(),
        },
        "square" => Predicate::Square { bits: p.at("bits").num(), limbs: p.at("limbs").num() },
        other => p.fail(format_args!("no predicate is called {other}")),
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// §4

#[test]
fn every_section_has_its_test() {
    let have: BTreeSet<&str> = vectors().as_object().unwrap().keys().map(|k| k.as_str()).filter(|k| !["format", "toy"].contains(k)).collect();
    assert_eq!(have, BTreeSet::from(SECTIONS), "the sections of the file and those that are checked here");
}

#[test]
fn params_section() {
    let all = section("params").entries();
    assert_eq!(all.len(), 3, "params: the number of sets");
    for (name, want) in all {
        let p = params(Set::from_name(&name).unwrap_or_else(|_| want.fail("is no parameter set")));
        want.at("n").is(p.n);
        want.at("q").is_list(p.q);
        want.at("p").is(p.p.map_or("null".to_string(), |p| p.to_string()));
        want.at("psi").is_list(p.psi);
        want.at("l_s").is(p.l_s);
        want.at("l_e").is(p.l_e);
    }
}

fn read(mut x: Xof, count: usize) -> Vec<u8> {
    let mut out = vec![0; count];
    x.fill(&mut out);
    out
}

#[test]
fn hash_section() {
    let s = section("hash");
    let key = s.at("key").fixed();
    for (tag, want) in s.at("tags").entries() {
        want.is_bytes(&tag_key(&tag));
    }
    for c in s.at("cases").items() {
        let (tag, x) = (c.at("tag").text(), c.at("x").hex());
        c.at("h").is_bytes(&h(tag, &x));
        c.at("prf").is_bytes(&prf(&key, tag, &x));
        c.at("xof").is_bytes(&read(xof(tag, &x), 200));
        c.at("prf_xof").is_bytes(&read(prf_xof(&key, tag, &x), 200));
    }
}

#[test]
fn samplers_section() {
    let s = section("samplers");
    let key = s.at("key").fixed();
    // `[tag, x]` of a stream
    let named = |c: &At, field: &str| { let f = c.at(field).each(2); (f[0].text(), f[1].hex()) };
    for c in s.at("uniform_ntt").items() {
        let (set, prime) = (c.at("set").set(), c.at("prime").num());
        let (tag, x) = named(&c, "xof");
        c.at("out").is_bytes(&pack_words(modulus(set, prime).q, &uniform_ntt(set, prime, &mut xof(tag, &x))));
    }
    type Sampler = fn(usize, &mut Xof) -> Vec<i8>;
    for (name, sampler) in [("ternary", ternary as Sampler), ("cbd21", cbd21 as Sampler)] {
        for c in s.at(name).items() {
            let (tag, x) = named(&c, "prf_xof");
            let count = c.at("count").num();
            c.at("count").is(params(c.at("set").set()).n);
            let mut stream = prf_xof(&key, tag, &x);
            let v = sampler(count, &mut stream);
            c.at("out").is_bytes(&i8s(&v));
            c.at("norm1").is(norm1(&v));
            // The stream does not say how far it was read: it has to go on where the reference's does
            let consumed: usize = c.at("consumed").num();
            let next = read(prf_xof(&key, tag, &x), consumed + 32).split_off(consumed);
            c.at("consumed").holds(read(stream, 32) == next, "the crate read another number of bytes from the stream");
        }
    }
    for c in s.at("smudge").items() {
        let (tag, x) = named(&c, "prf_xof");
        let (b, mut stream) = (c.at("b").num(), prf_xof(&key, tag, &x));
        let out: Vec<i128> = (0..4).map(|_| smudge(b, &mut stream)).collect();
        c.at("out").is_list(&out);
    }
    for c in s.at("subset_secret").items() {
        let (s, e) = subset_secret(c.at("set").set(), &c.at("seed").fixed());
        c.at("s").is_bytes(&i8s(&s));
        c.at("e").is_bytes(&i8s(&e));
    }
}

#[test]
fn ntt_section() {
    for c in section("ntt").items() {
        let (set, prime): (Set, usize) = (c.at("set").set(), c.at("prime").num());
        let (m, n) = (modulus(set, prime), params(set).n);
        let drawn = |name: &str| uniform_ntt(set, prime, &mut xof("bgv-crs", &[&seed(name)[..], &[prime as u8]].concat()));
        let (mut a, mut b) = (drawn("ntt-a"), drawn("ntt-b"));
        c.at("a").is_bytes(&pack_words(m.q, &a));
        c.at("b").is_bytes(&pack_words(m.q, &b));
        m.forward(&mut a);
        c.at("ntt_a_first").is_list(&a[..8]);
        c.at("ntt_a").is_bytes(&pack_words(m.q, &a));
        m.forward(&mut b);
        let mut product: Vec<u32> = a.iter().zip(&b).map(|(x, y)| m.mul(*x, *y)).collect();
        m.inverse(&mut product);
        c.at("a_times_b").is_bytes(&pack_words(m.q, &product));
        let mut x = vec![0; n];
        x[1] = 1;
        m.forward(&mut x);
        c.at("ntt_x_first").is_list(&x[..8]);
        c.at("ntt_x").is_bytes(&pack_words(m.q, &x));
    }
}

#[test]
fn pack_section() {
    for c in section("pack").items() {
        let (q, v): (u32, Vec<u32>) = (c.at("q").num(), c.at("values").nums());
        c.at("w").is(32 - q.leading_zeros());
        c.at("packed").is_bytes(&pack_words(q, &v));
        c.at("packed").holds(unpack_words(q, v.len(), &c.at("packed").hex()) == Ok(v.clone()), "the crate reads other values");
        c.at("refused").holds(unpack_words(q, v.len(), &c.at("refused").hex()) == Err(HeError::NotCanonical), "the crate takes a value of q");
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// §5 and §6

#[test]
fn committee_section() {
    for c in section("committee").items() {
        let of = Committee::new(c.at("n").num(), c.at("f").num()).unwrap();
        let ranks = || 0..of.subsets();
        c.at("s").is(of.subsets());
        c.at("subsets").each(of.subsets() as usize).iter().zip(ranks()).for_each(|(x, r)| x.is_list(&of.members(r)));
        c.at("dealers").is_list(&ranks().map(|r| of.first_dealer(r)).collect::<Vec<_>>());
        c.at("redealers").is_list(&ranks().map(|r| of.dealer(r, &[of.first_dealer(r)]).unwrap()).collect::<Vec<_>>());
        c.at("dealers_without_seat_0").is_list(&ranks().map(|r| of.dealer(r, &[0]).unwrap()).collect::<Vec<_>>());
        c.at("ranks_of").each(of.n() as usize).iter().zip(0..).for_each(|(x, seat)| x.is_list(&of.ranks_of(seat)));
    }
}

/// The program of `he` keeps who dealt and who passed; here that is done by the rules of §5.4 and §11.1 alone. Whose turn it is, the crate says.
#[test]
fn turns_section() {
    let s = section("turns");
    let c = Committee::new(s.at("n").num(), 2).unwrap();
    let count = c.subsets() as usize;
    let mut dealt = vec![false; count];
    // By rank, the dealers that f + 1 seats passed over
    let mut gone: Vec<Vec<u8>> = vec![vec![]; count];
    let mut passes: BTreeSet<(usize, u8, u8)> = BTreeSet::new();
    let turns = |dealt: &[bool], gone: &[Vec<u8>]| -> Vec<Option<u8>> {
        (0..count).map(|r| if dealt[r] { None } else { c.dealer(r as u32, &gone[r]) }).collect()
    };
    let shown = |t: &[Option<u8>]| -> Vec<String> { t.iter().map(|d| d.map_or("null".into(), |d| d.to_string())).collect() };
    s.at("turns").is_list(&shown(&turns(&dealt, &gone)));
    for step in s.at("steps").items() {
        step.unchecked("what", "text");
        let (seat, ranks): (u8, Vec<usize>) = (step.at("seat").num(), step.at("ranks").nums());
        let turn = turns(&dealt, &gone);
        let counts: Vec<usize> = match step.at("kind").text() {
            // Whole or not at all
            "deal" if ranks.iter().all(|r| turn[*r] == Some(seat)) => {
                ranks.iter().for_each(|r| dealt[*r] = true);
                ranks
            }
            "deal" => vec![],
            // The others are passed over, and for those it is no post
            "pass" => {
                let dealer: u8 = step.at("dealer").num();
                let counts: Vec<usize> = ranks.into_iter().filter(|r| turn[*r] == Some(dealer) && passes.insert((*r, dealer, seat))).collect();
                for r in &counts {
                    if passes.iter().filter(|p| p.0 == *r && p.1 == dealer).count() == c.quorum() {
                        gone[*r].push(dealer);
                    }
                }
                counts
            }
            other => step.fail(format_args!("no step is called {other}")),
        };
        step.at("counts").is_list(&counts);
        step.at("turns").is_list(&shown(&turns(&dealt, &gone)));
    }
}

#[test]
fn ceremony_section() {
    let (s, ep) = (section("ceremony"), epoch());
    let c = Committee::new(s.at("n").num(), s.at("f").num()).unwrap();
    s.at("log").is_bytes(&seed("log"));
    s.at("epoch").is(7);
    for ((seat, dk), want) in ep.seats.iter().zip(&ep.dk_seeds).zip(s.at("seats").each(4)) {
        want.at("id").is_bytes(&seat.id);
        want.at("dk_seed").is_bytes(dk);
        want.at("ek").is_bytes(&seat.ek);
    }
    s.at("roster_digest").is_bytes(&ep.digest);
    for want in s.at("domains").each(2) {
        let want = want.each(3);
        let domain = domain_id(&seed("log"), want[0].text());
        want[1].is_bytes(&domain);
        want[2].is_bytes(&eid(&domain, 7, &ep.digest));
    }
    s.at("eid").is_bytes(&ep.eid);
    s.at("seeds").is_all_bytes(&ep.seeds);
    let commits: Vec<_> = (0..).zip(&ep.seeds).map(|(r, x)| seed_commit(&ep.eid, r, x)).collect();
    s.at("commits").is_all_bytes(&commits);
    let seen_by = |seat| seen(&ep.eid, &c.ranks_of(seat).iter().map(|r| commits[*r as usize]).collect::<Vec<_>>());
    s.at("seen").is_all_bytes(&(0..4).map(seen_by).collect::<Vec<_>>());
    let (key, label) = (key_request(ep.eid, Set::B12, 64, "ceremony"), label_request(ep.eid, b"a label"));
    s.at("key_request").is_record(&key);
    s.at("label_request").is_record(&label);
    let (kid, lid) = (key.kid(), label.lid());
    s.at("kid").is_bytes(&kid);
    s.at("lid").is_bytes(&lid);
    s.at("key_seed").is_bytes(&key_seed(&ep.seeds[0], &kid));
    s.at("label_seed").is_bytes(&label_seed(&ep.seeds[0], &lid));
}

#[test]
fn box_section() {
    let s = section("box");
    s.at("refused_ek").holds(box_seal(&seed("eid"), 1, 2, &s.at("refused_ek").fixed(), &seed("coins"), &[seed("boxed/0")]) == Err(HeError::Box), "the crate seals to it");
    for c in s.at("cases").items() {
        let (eid, from, to): ([u8; 32], u8, u8) = (c.at("eid").fixed(), c.at("from").num(), c.at("to").num());
        let (dk, coins, seeds) = (c.at("dk_seed").fixed(), c.at("coins").fixed(), c.at("seeds").fixed_list::<32>());
        let ek = ek_from_seed(&dk);
        c.at("ek").is_bytes(&ek);
        let made = box_seal(&eid, from, to, &ek, &coins, &seeds).unwrap();
        c.at("kemct_sha256").is_bytes(&Sha256::digest(&made[..1088]));
        // The crate shows `ss` to nobody. So it is held against what follows from it: the stream that lies on the seeds
        let ctx = [&eid[..], &(from as u16).to_le_bytes(), &(to as u16).to_le_bytes(), &(seeds.len() as u16).to_le_bytes()].concat();
        let stream = read(xof("box-stream", &[c.at("ss").hex(), ctx].concat()), 32 * seeds.len());
        let body: Vec<u8> = made[1088..].iter().zip(&stream).map(|(x, s)| x ^ s).collect();
        c.at("ss").holds(body == seeds.concat(), "the crate's box is not under this shared secret");
        c.at("box").is_bytes(&made);
        c.at("box_hash").is_bytes(&box_digest(&made));
        let count = seeds.len();
        c.at("box").holds(box_open(&eid, from, to, &dk, &made, count).as_ref() == Ok(&seeds), "the key does not open it");
        c.at("box").holds(box_open_with_coins(&eid, from, to, &ek, &coins, &made, count).as_ref() == Ok(&seeds), "the coins do not open it");
        let bad = c.at("refused").hex();
        c.at("refused").holds(box_open(&eid, from, to, &dk, &bad, count) == Err(HeError::Box), "the key opens it");
        c.at("refused").holds(box_open_with_coins(&eid, from, to, &ek, &coins, &bad, count) == Err(HeError::Box), "the coins open it");
    }
}

#[test]
fn windows_section() {
    let w = section("windows");
    let c = Committee::new(w.at("n").num(), w.at("f").num()).unwrap();
    let (eid, domain, seeds): ([u8; 32], [u8; 32], _) = (w.at("eid").fixed(), w.at("domain").fixed(), w.at("seeds").fixed_list::<32>());
    let window_ms: u32 = w.at("window_ms").num();
    let (day, window) = window_of(w.at("time_ms").num(), window_ms).unwrap();
    let per_day = windows_per_day(window_ms).unwrap();
    w.at("day").is(day);
    w.at("window").is(window);
    w.at("per_day").is(per_day);

    let lids: Vec<_> = (0..per_day).map(|i| window_lid(&eid, &domain, window_ms, day, i)).collect();
    w.at("lids").is_all_bytes(&lids);
    w.at("lid_of_other_length").is_bytes(&window_lid(&eid, &domain, window_ms / 2, day, window));
    w.at("opened").is_bytes(&opened_digest(&seeds.iter().map(|s| label_seed(s, &lids[window as usize])).collect::<Vec<_>>()));
    let mut parts = Vec::new();
    for ((seed_a, want_seeds), want_parts) in seeds.iter().zip(w.at("window_seeds").each(seeds.len())).zip(w.at("parts").each(seeds.len())) {
        let seeds: Vec<_> = lids.iter().map(|l| label_seed(seed_a, l)).collect();
        want_seeds.is_all_bytes(&seeds);
        let of: Vec<_> = lids.iter().zip(&seeds).map(|(l, s)| pack(&lk_part(l, s))).collect();
        want_parts.is_all_bytes(&of);
        parts.push(of);
    }

    let leaves: Vec<_> = (0..c.n())
        .map(|seat| day_leaves(&eid, &domain, window_ms, day, &c.ranks_of(seat).iter().map(|r| (*r, seeds[*r as usize])).collect::<Vec<_>>()).unwrap())
        .collect();
    w.at("leaves").each(leaves.len()).iter().zip(&leaves).for_each(|(x, l)| x.is_all_bytes(l));
    let roots: Vec<_> = leaves.iter().map(|l| day_root(l)).collect();
    w.at("roots").is_all_bytes(&roots);

    // What an author fetches: of each subset the part, and its proofs under the roots of the first f + 1 members
    let fetched: Vec<(Vec<u8>, Vec<PartProof>)> = (0u32..)
        .zip(w.at("proofs").each(seeds.len()))
        .map(|(rank, want)| {
            let proof = |(seat, want): (&u8, &At)| {
                want.at("seat").is(seat);
                let (place, _) = leaf_place(&c, *seat, rank, window, per_day).unwrap();
                want.at("place").is(place);
                want.at("path").is_all_bytes(&day_path(&leaves[*seat as usize], place as usize).1);
                PartProof { seat: *seat, root: roots[*seat as usize], path: want.at("path").fixed_list() }
            };
            let proofs = c.members(rank).iter().take(c.quorum()).zip(&want.each(c.quorum())).map(proof).collect();
            (parts[rank as usize][window as usize].clone(), proofs)
        })
        .collect();
    let public = window_public(&c, &eid, &domain, window_ms, day, window, &fetched).unwrap_or_else(|_| w.at("proofs").fail("the crate refuses the reference's proofs"));
    w.at("public_key").is_bytes(&pack(&public.b));
    w.at("pkid").is_bytes(&public.pkid);

    for m in w.at("merkle").items() {
        m.at("root").is_bytes(&day_root(&m.at("leaves").fixed_list::<32>()));
    }
}

#[test]
fn lkem_section() {
    for c in section("lkem").items() {
        let n: u8 = c.at("n").num();
        let of = Committee::new(n, c.at("f").num()).unwrap();
        let request = label_request(eid_for(n), format!("label of {n}").as_bytes());
        c.at("request").is_record(&request);
        let lid = request.lid();
        c.at("lid").is_bytes(&lid);
        let sigmas: Vec<_> = subset_seeds(n, of.subsets()).iter().map(|s| label_seed(s, &lid)).collect();
        c.at("sigmas").is_all_bytes(&sigmas);
        // `lkem` keeps `â` to itself, so this is the same made again from public parts. That it is the one in use shows in `part0`
        c.at("crs").is_bytes(&pack(&Poly::uniform(Set::L10, 1, |_| xof("lk-crs", &lid))));
        let parts: Vec<_> = sigmas.iter().map(|s| lk_part(&lid, s)).collect();
        c.at("part0").is_bytes(&pack(&parts[0]));
        c.at("part_digests").is_all_bytes(&(0..).zip(&parts).map(|(r, p)| lk_part_digest(r, p)).collect::<Vec<_>>());
        // So is `s`, whose sum `LkSecret` keeps to itself
        let s = sigmas.iter().fold(vec![0i8; 1024], |sum, x| sum.iter().zip(subset_secret(Set::L10, x).0).map(|(a, b)| a + b).collect());
        c.at("s").is_bytes(&i8s(&s));
        let (sk, pk) = lk_secret(&lid, &sigmas);
        c.at("b").is_bytes(&pack(&pk.b));
        c.at("pkid").is_bytes(&pk.pkid);
        c.at("b").holds(lk_public(&lid, &parts) == pk, "the parts do not add up to the key that the seeds give");

        // And the coins, which `lk_encaps` does not show
        let m: [u8; 32] = c.at("m").fixed();
        let start = || xof("lk-coins", &[&lid[..], &pk.pkid, &m].concat());
        let mut coins = start();
        c.at("u").is_bytes(&i8s(&ternary(1024, &mut coins)));
        let after_u: usize = c.at("coins_after_u").num();
        let rest = read(start(), after_u + 6 * (1024 + 256)).split_off(after_u);
        c.at("e1").is_bytes(&i8s(&cbd21(1024, &mut coins)));
        c.at("e0").is_bytes(&i8s(&cbd21(256, &mut coins)));
        let mut again = start();
        ternary(1024, &mut again);
        c.at("coins_after_u").holds(read(again, rest.len()) == rest, "the crate read another number of bytes for u");

        let (ct, k) = lk_encaps(&pk, &m);
        c.at("ct").is_record(&ct);
        c.at("k").is_bytes(&k);
        c.at("box_id").is_bytes(&ct.box_id());
        c.at("ct").holds(lk_decaps(&sk, &pk, &ct) == Some(k), "it does not open");
        for bad in c.at("not_open").items() {
            let ct = LkemCt::decode(&bad.hex()).unwrap_or_else(|_| bad.fail("the crate does not read the record"));
            bad.holds(lk_decaps(&sk, &pk, &ct).is_none(), "the crate opens it");
        }
    }
}

#[test]
fn reseal_section() {
    let (s, ep) = (section("reseal"), epoch());
    let requests = [ep.eid, seed("next-eid")].map(|eid| label_request(eid, b"waits"));
    s.at("requests").each(2).iter().zip(&requests).for_each(|(x, r)| x.is_record(r));
    let (old, new) = (requests[0].lid(), requests[1].lid());
    s.at("old_lid").is_bytes(&old);
    s.at("new_lid").is_bytes(&new);
    let sigmas: Vec<_> = (0..4).map(|r| label_seed(&seed(&format!("next/{r}")), &new)).collect();
    s.at("new_sigmas").is_all_bytes(&sigmas);
    let (sk, pk) = lk_secret(&new, &sigmas);
    s.at("new_b").is_bytes(&pack(&pk.b));
    for (seed_a, c) in ep.seeds.iter().zip(s.at("items").each(4)) {
        c.at("seed_a").is_bytes(seed_a);
        // Inside `lk_reseal`; made again here
        c.at("m").is_bytes(&prf(seed_a, "reseal", &[old, new].concat()));
        let sealed = lk_reseal(seed_a, &old, &pk);
        c.at("payload").is_bytes(&sealed);
        c.at("digest").is_bytes(&reseal_digest(c.at("rank").num(), &sealed));
        let opened = lk_reseal_open(&sk, &pk, &sealed).unwrap_or_else(|| c.at("payload").fail("it does not open"));
        c.at("opens_to").is_bytes(&opened);
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// §8: bounds

#[test]
fn bounds_section() {
    let s = section("bounds");
    for c in s.at("threshold").items() {
        let n: u8 = c.at("n").num();
        let subsets = Committee::new(n, (n - 1) / 3).unwrap().subsets();
        c.at("s").is(subsets);
        let shape = KeyShape::threshold(c.at("set").set(), subsets, c.at("dmax").num()).unwrap_or_else(|e| c.fail(format_args!("the crate refuses it: {e:?}")));
        c.at("kappa").is(shape.kappa);
        c.at("nu_fresh").is(nu_fresh(shape.set, subsets).0);
        c.at("possible").is(possible(&shape));
        // Where there is no room the crate says 0, and there is no `b` to speak of
        let none = c.at("nu_max").v.is_null();
        let or_null = |x: u128| if none && nu_max(&shape) == Nu(0) { "null".to_string() } else { x.to_string() };
        c.at("nu_max").is(or_null(nu_max(&shape).0));
        c.at("b").is(or_null(smudge_bits(&shape) as u128));
    }
    for c in s.at("single").items() {
        let shape = KeyShape::single(c.at("set").set(), c.at("t").num()).unwrap();
        c.at("nu_fresh").is(nu_fresh(shape.set, 1).0);
        c.at("nu_max").is(nu_max(&shape).0);
    }
    for c in s.at("rules").items() {
        let (set, s, a, b): (Set, u32, u128, u128) = (c.at("set").set(), c.at("s").num(), c.at("a").num(), c.at("b").num());
        let (p, t) = (params(set), T16 as u128);
        // [[argument, ν], …]
        let table = |field: &str, f: &dyn Fn(i64) -> u128| c.at(field).items().iter().for_each(|x| { let x = x.each(2); x[1].is(f(x[0].num())) });
        c.at("add").is(nu_add(a, b));
        c.at("add_plain").is(nu_add_plain(a));
        c.at("neg").is(nu_neg(a));
        table("mul_scalar", &|k| nu_mul(k.unsigned_abs() as u128, a));
        table("mul_plain_norm1", &|norm| nu_mul(norm as u128, a));
        c.at("rho").is(nu_rounding(set, s, t));
        table("mod_switch_from", &|level| nu_switch(set, s, p.q[level as usize - 1], t, a));
        if set == Set::B13 {
            c.at("tensor").is(nu_tensor(p.n as u128, t, a, b));
            c.at("eps_rlk").is(nu_rlk(set, s));
            table("relin_of_a", &|level| nu_relinearise(set, s, level as u8, t, a));
        }
    }
    for c in s.at("fits").items() {
        c.at("largest").is(nu_room(c.at("set").set(), c.at("level").num(), T16));
    }
    message_bounds(&s.at("messages"));
}

/// The crate says the bounds of a job's outputs alone (`Job::messages`), and refuses one that cannot be decoded without saying its bound. So each
/// operand is made by a circuit, and of a result that is too large only the refusal shows.
fn message_bounds(s: &At) {
    s.at("n").is(params(Set::B12).n);
    let message = |x: &[At]| (x[0].num::<u128>(), x[1].flag(), x[2].num::<usize>());
    let decoded = |(most, signed, _): (u128, bool, usize)| most < if signed { 1 << 15 } else { 1 << 16 };
    let is = |at: &At, got: Result<(u128, bool, usize), HeError>, want: (u128, bool, usize)| {
        let want = if decoded(want) { Ok(want) } else { Err(HeError::Bound) };
        at.holds(got == want, &format!("the crate says {got:?}, the reference {want:?} ([μ, signed, len], or refused)"));
    };
    let alone = |input| Made { inputs: vec![input], circuit: vec![Op::Input { dst: 0, index: 0 }] }.last();
    for c in s.at("inputs").items() {
        is(&c, alone(Some(predicate(&c.at("pred")))), message(&c.at("message").each(3)));
    }
    is(&s.at("left_out"), alone(None), message(&s.at("left_out").each(3)));
    for c in s.at("ops").items() {
        let mut made = Made::default();
        let a = made.operand(message(&c.at("a").each(3)));
        let op = match c.at("op").text() {
            name @ ("add" | "sub" | "mul") => {
                let b = made.operand(message(&c.at("b").each(3)));
                let dst = made.next();
                match name {
                    "add" => Op::Add { dst, a, b },
                    "sub" => Op::Sub { dst, a, b },
                    _ => Op::Mul { dst, a, b },
                }
            }
            "scale" => Op::Scale { dst: made.next(), a, k: c.at("k").num() },
            "pmul" => Op::Pmul { dst: made.next(), a, plain: Operand::Inline(plain(Set::B12, T16, &c.at("p").sparse())) },
            other => c.fail(format_args!("no operation is called {other}")),
        };
        made.circuit.push(op);
        is(&c.at("out"), made.last(), message(&c.at("out").each(3)));
    }
    for c in s.at("decoded_t16").items() {
        let (x, mut made) = (c.each(4), Made::default());
        let want = message(&x);
        made.operand(want);
        x[3].is(decoded(want));
        is(&c, made.last(), want);
    }
}
/// A circuit in which every operation writes to the register of its own number, and the last is the result.
#[derive(Default)]
struct Made {
    inputs: Vec<Option<Predicate>>,
    circuit: Vec<Op>,
}
impl Made {
    fn next(&self) -> u16 {
        self.circuit.len() as u16
    }
    fn last(self) -> Result<(u128, bool, usize), HeError> {
        let outputs = vec![JobOutput { of: Source::Register(self.next() - 1), j: vec![0] }];
        let job = Job { kid: [0; 32], inputs: Inputs::Prefix { prefix: vec![0x80], begins: None }, circuit: self.circuit, outputs };
        job.messages(Set::B12, &self.inputs).map(|m| (m[0].most, m[0].signed, m[0].len))
    }
    fn input(&mut self, pred: Option<Predicate>) -> u16 {
        let dst = self.next();
        self.circuit.push(Op::Input { dst, index: self.inputs.len() as u32 });
        self.inputs.push(pred);
        dst
    }
    /// A register with this message. What no input can say is a sum of ones, negated in the end if it is to be signed.
    fn operand(&mut self, (most, signed, len): (u128, bool, usize)) -> u16 {
        if len == 0 {
            assert!(most == 0 && !signed);
            return self.input(None);
        }
        if most <= 32767 {
            let hi = most as i32;
            return self.input(Some(Predicate::Range { lo: if signed { -hi } else { 0 }, hi, count: len as u16 }));
        }
        let one = self.input(Some(Predicate::Range { lo: 0, hi: 1, count: len as u16 }));
        let mut x = one;
        for bit in (0..127 - most.leading_zeros()).rev() {
            x = self.add(x, x);
            if most >> bit & 1 == 1 {
                x = self.add(x, one);
            }
        }
        if signed {
            let dst = self.next();
            self.circuit.push(Op::Scale { dst, a: x, k: -1 });
            x = dst;
        }
        x
    }
    fn add(&mut self, a: u16, b: u16) -> u16 {
        let dst = self.next();
        self.circuit.push(Op::Add { dst, a, b });
        dst
    }
}

/// `δ` itself is inside `bgv::divide`. But dividing a component that has x for the prime m and 0 for all others gives −δ/m, so δ shows modulo every
/// prime that is left: through `mod_switch` for a prime of Q, and for P through `mul` with a made-up relinearisation key.
///
/// **Not reproduced:** m = 65929217 of B12. Switching by it would leave one prime of 26 bits, where the rounding alone breaks the bound of §8.4, so the
/// crate refuses.
#[test]
fn deltas_section() {
    for c in section("deltas").items() {
        let (set, m): (Set, u32) = (c.at("set").set(), c.at("m").num());
        c.at("t").is(T16);
        let by = (0..primes(set) as usize).find(|i| modulus(set, *i).q == m).unwrap_or_else(|| c.at("m").fail("is no prime of the set"));
        let cases: Vec<(u32, i64, At)> = c.at("cases").items().into_iter().map(|x| { let v = x.each(2); (v[0].num(), v[1].num(), x) }).collect();
        let out = match minus_delta_over_m(set, by, &cases.iter().map(|x| x.0).collect::<Vec<_>>()) {
            Ok(out) => out,
            Err(HeError::Bound) if (set, by) == (Set::B12, 1) => continue,
            Err(e) => c.fail(format_args!("the crate refuses to divide by {m}: {e:?}")),
        };
        for (q, r) in out.parts() {
            for ((x, delta, at), r) in cases.iter().zip(r) {
                let q = q.q as u64;
                let got = (q - *r as u64) % q * (m as u64 % q) % q;
                let want = delta.rem_euclid(q as i64) as u64;
                at.holds(got == want, &format!("δ of {x} is {got} modulo {q} in the crate, {want} in the reference"));
            }
        }
    }
}
fn minus_delta_over_m(set: Set, by: usize, xs: &[u32]) -> Result<Poly, HeError> {
    let (n, count) = (params(set).n, params(set).q.len());
    let alone = || {
        let mut p = Poly::zero(set, by as u8 + 1, false);
        p.r[by * n..][..xs.len()].copy_from_slice(xs);
        ntt(&mut p);
        p
    };
    let ct = |c0: Poly, c1: Poly| Ciphertext { set, t: T16, s: 1, kid: [0; 32], level: c0.level, nu: Nu(0), c0, c1 };
    let mut out = if by < count {
        mod_switch(&ct(alone(), Poly::zero(set, by as u8 + 1, true)), 1)?.c0
    } else {
        // c1 is the polynomial 1, so the first digit of c1·c1 is 1 and the key's first polynomial is what gets divided
        let level = count as u8;
        let mut one = Poly::zero(set, level, true);
        one.r.fill(1);
        let mut key = vec![Poly::zero(set, level + 1, true); 2 * count];
        key[0] = alone();
        let r: Vec<u8> = key.iter().flat_map(pack).collect();
        let rlk = RelinKey::decode(&encode(&map(vec![("v", 1u8.into()), ("kid", vec![0u8; 32].into()), ("r", r.into())])))?;
        let a = ct(Poly::zero(set, level, true), one);
        mul(&a, &a, &rlk)?.c0
    };
    intt(&mut out);
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// §8: keys and ciphertexts

/// `{level, nu, ctid, bytes}`.
#[track_caller]
fn check_ct(want: &At, ct: &Ciphertext) {
    want.at("level").is(ct.level);
    want.at("nu").is(ct.nu.0);
    want.at("bytes").is_record(ct);
    want.at("ctid").is_bytes(&ct.id());
}
/// With `noise` and `values` as well. The crate decrypts with a whole secret only for a person's own key, so the tests' own decryption measures the
/// crate's ciphertext. That takes four primes at most: 2^120 is far more than any number here, so they say the same as five.
#[track_caller]
fn check_opened(want: &At, ct: &Ciphertext, s: &[i32]) {
    check_ct(want, ct);
    let level = ct.level.min(4);
    let (values, noise) = measure(&Ciphertext { level, c0: ct.c0.truncated(level), c1: ct.c1.truncated(level), ..ct.clone() }, s);
    want.at("noise").is(noise);
    for v in want.at("values").items() {
        let v = v.each(2);
        v[1].is(values[v[0].num::<usize>()]);
    }
}

struct Key {
    shape: KeyShape,
    /// `seed_{A,kid}` by rank.
    sigmas: Vec<[u8; 32]>,
    pk: PublicKey,
    /// The whole secret, which nobody knows in truth.
    s: Vec<i32>,
}
fn check_key(k: &At) -> Key {
    let (set, n): (Set, u8) = (k.at("set").set(), k.at("n").num());
    let subsets = Committee::new(n, k.at("f").num()).unwrap().subsets();
    k.at("s").is(subsets);
    k.at("t").is(T16);
    let shape = KeyShape::threshold(set, subsets, k.at("dmax").num()).unwrap();
    k.at("kappa").is(shape.kappa);
    let request = key_request(eid_for(n), set, k.at("dmax").num(), &format!("{}/{n}", set.name()));
    k.at("request").is_record(&request);
    k.at("request").holds(request.shape(subsets).as_ref() == Ok(&shape), "the crate makes another shape of the request");
    let kid = request.kid();
    k.at("kid").is_bytes(&kid);
    let sigmas: Vec<_> = subset_seeds(n, subsets).iter().map(|s| key_seed(s, &kid)).collect();
    k.at("sigmas").is_all_bytes(&sigmas);
    // `bgv` keeps `â` to itself: made again from public parts. That it is the one in use shows in `parts`
    k.at("crs").is_bytes(&pack(&Poly::uniform(set, top_level(set), |i| xof("bgv-crs", &[&kid[..], &[i]].concat()))));
    let parts: Vec<_> = sigmas.iter().map(|s| bgv_part(&shape, &kid, s).unwrap()).collect();
    k.at("parts").is_all_bytes(&parts.iter().map(pack).collect::<Vec<_>>());
    k.at("part_digests").is_all_bytes(&(0..).zip(&parts).map(|(r, p)| part_digest(r, p)).collect::<Vec<_>>());
    let pk = bgv_public(&shape, &kid, &parts).unwrap();
    k.at("public_key").is_record(&pk);
    k.at("pkid").is_bytes(&pk.id());
    let mut s = vec![0; params(set).n];
    for sigma in &sigmas {
        s.iter_mut().zip(subset_secret(set, sigma).0).for_each(|(s, x)| *s += x as i32);
    }
    Key { shape, sigmas, pk, s }
}

fn check_threshold(want: &At, key: &Key, ct: &Ciphertext) {
    want.unchecked("what", "text");
    want.at("nu_max").is(nu_max(&key.shape).0);
    want.at("b").is(smudge_bits(&key.shape));
    let j: Vec<u16> = want.at("j").nums();
    want.at("c0").is_rows(&residues_at(ct, &j).unwrap(), j.len());
    let shares: Vec<Vec<u32>> = key.sigmas.iter().map(|s| share(&key.shape, ct, s, &j).unwrap()).collect();
    want.at("shares").each(shares.len()).iter().zip(&shares).for_each(|(x, s)| x.is_rows(s, j.len()));
    want.at("share_bytes").is_all_bytes(&shares.iter().map(|s| pack_residues(ct.set, s)).collect::<Vec<_>>());
    let digests: Vec<_> = (0..).zip(&shares).map(|(r, s)| share_digest(ct.set, r, std::slice::from_ref(s))).collect();
    want.at("share_digests").is_all_bytes(&digests);
    want.at("values").is_list(&combine(ct, &j, &shares.iter().map(|s| &s[..]).collect::<Vec<_>>()).unwrap());
}

fn b12(name: &str) {
    let w = section(name);
    let key = check_key(&w);
    let (set, n) = (Set::B12, params(Set::B12).n);

    // A dense plaintext, and one at the ends of the range
    let rule = w.at("m_rule").each(3);
    rule[1].is_bytes(&seed("m/b12"));
    let mut drawn = xof("enc-u", &seed("m/b12"));
    let dense: Vec<i32> = (0..n).map(|_| i16::from_le_bytes(drawn.take()) as i32).collect();
    let ends: Vec<i32> = (0..n as i32).map(|i| if i % 3 == 0 { 32767 } else { -32768 }).collect();
    let m = [dense, ends].map(|m| Plaintext::new(set, T16, &m).unwrap());
    let cts: Vec<Ciphertext> = m
        .iter()
        .zip(w.at("enc").each(2))
        .map(|(m, e)| {
            e.at("m_i32le").is_bytes(&m.coeffs().iter().flat_map(|c| c.to_le_bytes()).collect::<Vec<_>>());
            e.at("m_first").is_list(&m.coeffs()[..8]);
            e.at("plaintext").is_record(m);
            let ct = encrypt(&key.pk, m, &e.at("seed").fixed()).unwrap();
            check_opened(&e.at("ct"), &ct, &key.s);
            ct
        })
        .collect();
    // `encrypt` does not show its coins: drawn again as it does
    let (coins, s) = (w.at("enc_coins"), seed("enc/1"));
    coins.at("u").is_bytes(&i8s(&ternary(n, &mut prf_xof(&s, "enc-u", &[]))));
    coins.at("e0").is_bytes(&i8s(&cbd21(n, &mut prf_xof(&s, "enc-e0", &[]))));
    coins.at("e1").is_bytes(&i8s(&cbd21(n, &mut prf_xof(&s, "enc-e1", &[]))));

    let (a, b) = (&cts[0], &cts[1]);
    for op in w.at("ops").items() {
        let arg = op.at("arg");
        let out = match op.at("op").text() {
            "add" => add(a, b),
            "sub" => sub(a, b),
            "add_plain" => add_plain(a, &m[1]),
            "mul_scalar" => mul_scalar(a, arg.num()),
            "mul_plain" => mul_plain(a, &plain(set, T16, &arg.sparse())),
            "mod_switch" => mod_switch(if arg.num::<u8>() == 1 { a } else { b }, arg.num()),
            other => op.fail(format_args!("no operation is called {other}")),
        };
        check_opened(&op.at("out"), &out.unwrap_or_else(|e| op.fail(format_args!("the crate refuses it: {e:?}"))), &key.s);
    }
    let last = add(&mul_plain(a, &plain(set, T16, &[(0, 3), (1, -2), (n - 1, 7)])).unwrap(), b).unwrap();
    let t = w.at("threshold");
    check_opened(&t.at("ct"), &last, &key.s);
    check_threshold(&t, &key, &last);
}
#[test]
fn b12_n4_section() {
    b12("b12_n4");
}
#[test]
fn b12_n7_section() {
    b12("b12_n7");
}

#[test]
fn b13_n4_section() {
    let w = section("b13_n4");
    let key = check_key(&w);
    let kid = *key.pk.kid();

    let one: Vec<Rkg1> = key.sigmas.iter().map(|s| rkg_round1(&kid, s)).collect();
    w.at("rkg1").is_all_bytes(&one.iter().map(Rkg1::to_bytes).collect::<Vec<_>>());
    w.at("rkg1_digests").is_all_bytes(&(0..).zip(&one).map(|(r, x)| x.digest(r)).collect::<Vec<_>>());
    let sum = rkg_sum1(&one).unwrap();
    w.at("rkg1_sum").is_bytes(&sum.to_bytes());
    w.at("rkg1_sum_digest").is_bytes(&sum.sum_digest());
    let two: Vec<Rkg2> = key.sigmas.iter().map(|s| rkg_round2(&kid, s, &sum).unwrap()).collect();
    w.at("rkg2").is_all_bytes(&two.iter().map(Rkg2::to_bytes).collect::<Vec<_>>());
    w.at("rkg2_digests").is_all_bytes(&(0..).zip(&two).map(|(r, x)| x.digest(r)).collect::<Vec<_>>());
    let rlk = rkg_finish(&sum, &two).unwrap();
    w.at("relin_key").is_record(&rlk);
    w.at("relin_key_digest").is_bytes(&rlk.id());

    let cts: Vec<Ciphertext> = w
        .at("enc")
        .each(2)
        .iter()
        .map(|e| {
            let ct = encrypt(&key.pk, &plain(Set::B13, T16, &e.at("m").sparse()), &e.at("seed").fixed()).unwrap();
            check_opened(&e.at("ct"), &ct, &key.s);
            ct
        })
        .collect();
    let (a, b, m) = (&cts[0], &cts[1], w.at("mul"));
    // `mul` relinearises at once and never shows a tensor: this is the same from the ring's public functions
    let mut d1 = pointwise(&a.c0, &b.c1);
    d1.add_product(&a.c1, &b.c0);
    m.at("tensor").is_all_bytes(&[pointwise(&a.c0, &b.c0), d1, pointwise(&a.c1, &b.c1)].map(|d| pack(&d)));
    m.at("nu_tensor").is(nu_tensor(params(Set::B13).n as u128, T16 as u128, a.nu.0, b.nu.0));
    let product = mul(a, b, &rlk).unwrap();
    check_opened(&m.at("out"), &product, &key.s);
    let low = mul(&mod_switch(a, 1).unwrap(), &mod_switch(b, 1).unwrap(), &rlk).unwrap();
    check_opened(&w.at("mul_at_level_4"), &low, &key.s);
    let done = mod_switch(&product, 2).unwrap();
    check_opened(&w.at("mod_switch_2"), &done, &key.s);
    check_threshold(&w.at("threshold"), &key, &done);

    // A dot product of two encrypted vectors, and an input that is left out at the top level
    let circuit = vec![Op::Input { dst: 0, index: 0 }, Op::Input { dst: 1, index: 1 }, Op::Mul { dst: 0, a: 0, b: 1 }, Op::Drop { dst: 2, a: 0, count: 2 }];
    let outputs = vec![JobOutput { of: Source::Register(2), j: vec![7] }, JobOutput { of: Source::Each, j: vec![0] }];
    check_job(&w.at("job"), &key, Some(&rlk), circuit, outputs);
}

#[test]
fn single_section() {
    let s = section("single");
    let b13 = s.at("b13");
    let (sk, pk) = single_keygen(Set::B13, T16, &b13.at("seed").fixed()).unwrap();
    b13.at("sigma").is_bytes(sk.sigma());
    b13.at("kid").is_bytes(pk.kid());
    b13.at("public_key").is_record(&pk);
    b13.at("relin_key").is_record(&rkg_single(&sk).unwrap());
    for c in s.at("items").items() {
        let (set, t): (Set, u64) = (c.at("set").set(), c.at("t").num());
        let (sk, pk) = single_keygen(set, t, &c.at("seed").fixed()).unwrap();
        c.at("sigma").is_bytes(sk.sigma());
        c.at("secret_key").is_bytes(&sk.encode());
        let again = SecretKey::decode(&c.at("secret_key").hex()).unwrap_or_else(|_| c.at("secret_key").fail("the crate does not read it"));
        c.at("kid").is_bytes(pk.kid());
        c.at("public_key").is_record(&pk);
        c.at("pkid").is_bytes(&pk.id());
        let query = plain(set, t, &c.at("query").sparse());
        let ct = encrypt(&pk, &query, &c.at("enc_seed").fixed()).unwrap();
        check_ct(&c.at("ct"), &ct);
        let items: Vec<i32> = c.at("items").nums();
        let answer = mul_plain(&ct, &Plaintext::new(set, t, &items).unwrap()).unwrap();
        check_ct(&c.at("answer"), &answer);
        let (values, noise) = decrypt_single(&again, &answer).unwrap();
        c.at("noise").is(noise);
        c.at("values").is_list(&values);
        // The scores of §13.6, from the query as it lies there, in reverse
        let d: usize = c.at("d").num();
        for (i, v) in items.chunks_exact(d).enumerate() {
            let score: i64 = v.iter().zip(query.coeffs()[..d].iter().rev()).map(|(x, y)| *x as i64 * *y as i64).sum();
            c.at("values").holds(values[i * d + d - 1] == score, &format!("the score of item {i} is not its dot product"));
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// §9 to §11

#[test]
fn predicates_section() {
    for c in section("predicates").items() {
        let p = predicate(&c.at("pred"));
        c.at("bytes").is_record(&p);
        c.at("predid").is_bytes(&p.id());
        for x in c.at("cases").items() {
            x.at("holds").is(holds(&p, &plain(Set::B12, T16, &x.at("m").sparse())));
        }
    }
}

#[test]
fn seal_section() {
    let s = section("seal");
    let (_, pk) = single_keygen(Set::B12, T16, &s.at("key_seed").fixed()).unwrap();
    s.at("subsets").is(pk.s());
    let parts = s.at("ctx_parts").fixed_list::<32>();
    let ctx = context(&parts[0], &parts[1], &parts[2]);
    s.at("ctx").is_bytes(&ctx);
    let m = plain(Set::B12, T16, &s.at("m").sparse());
    let input = SealInput { pk: pk.encode(), m: m.encode(), seed: s.at("enc_seed").fixed(), pred: predicate(&s.at("pred")).encode(), ctx };
    s.at("input").is_record(&input);
    let (stdout, ct) = seal_statement(&input.encode()).unwrap_or_else(|e| s.fail(format_args!("the crate refuses it: {e:?}")));
    s.at("stdout").is_bytes(&stdout);
    check_ct(&s.at("ct"), &ct);
}

#[test]
fn content_section() {
    for c in section("content").items() {
        let size: usize = c.at("len").num();
        let bytes: Vec<u8> = match c.at("fill").text() {
            "zero" => vec![0; size],
            "i mod 251" => (0..size).map(|i| (i % 251) as u8).collect(),
            other => c.fail(format_args!("nothing here fills with {other}")),
        };
        c.at("name").is(content_name(&bytes));
    }
}

/// A job from its row to its result, with these operations and outputs. Gives the inputs back, for other jobs over them.
fn check_job(s: &At, key: &Key, rlk: Option<&RelinKey>, circuit: Vec<Op>, outputs: Vec<JobOutput>) -> Vec<(Contribution, Vec<u8>)> {
    let (set, pkid) = (key.shape.set, key.pk.id());
    let wants = s.at("inputs").items();
    let given: Vec<(Contribution, Vec<u8>)> = wants
        .iter()
        .zip(0..)
        .map(|(c, i)| {
            let who = format!("voter/{i}");
            let ct = encrypt(&key.pk, &plain(set, T16, &c.at("m").sparse()), &c.at("seed").fixed()).unwrap();
            check_ct(&c.at("ct"), &ct);
            let content = ct.encode();
            let row = Contribution {
                ctx: context(&seed("scope-topic"), &seed("round"), &seed(&who)),
                ctid: ct.id(),
                pred: predicate(&c.at("pred")),
                cas: content_name(&content),
                proof: format!("cas:sha256-{}", hex(&seed(&format!("proof/{who}")))),
            };
            c.at("row").is_record(&row);
            (row, content)
        })
        .collect();
    let ok: Vec<bool> = wants.iter().map(|c| c.at("ok").flag()).collect();

    let path = |steps: Vec<Val<'static>>| encode(&Val::Array(steps));
    let list = (0..given.len()).map(|i| path(vec!["vote".into(), vec![i as u8].into()])).collect();
    let job = Job { kid: *key.pk.kid(), inputs: Inputs::List(list), circuit, outputs };
    s.at("job").is_record(&job);
    s.at("topic").is(scope().topic);
    let steps = path(vec!["job".into(), 7u8.into()]);
    s.at("path").is_bytes(&steps);
    let reference = job_ref(&scope().topic, &steps, &job.encode());
    s.at("job_ref").is_bytes(&reference);

    let inputs = job_inputs(&pkid, &given, &ok);
    let (header, outputs) =
        eval(&reference, &job, &key.shape, &key.pk, rlk, &inputs).unwrap_or_else(|e| s.fail(format_args!("the crate refuses the job: {e:?}")));
    s.at("header").is_record(&header);
    s.at("header_digest").is_bytes(&header.digest());
    for ((want, ct), o) in s.at("outputs").each(outputs.len()).iter().zip(&outputs).zip(&header.outputs) {
        check_ct(want, ct);
        want.at("j").is_list(&o.j);
        want.at("signed").is(o.signed);
    }

    // By rank, then by output
    let shares: Vec<Vec<Vec<u32>>> =
        key.sigmas.iter().map(|k| outputs.iter().zip(&header.outputs).map(|(ct, o)| share(&key.shape, ct, k, &o.j).unwrap()).collect()).collect();
    let bytes: Vec<Vec<Vec<u8>>> = shares.iter().map(|of| of.iter().map(|r| pack_residues(set, r)).collect()).collect();
    s.at("share_bytes").each(bytes.len()).iter().zip(&bytes).for_each(|(x, b)| x.is_all_bytes(b));
    let digests: Vec<_> = (0..).zip(&shares).map(|(r, of)| share_digest(set, r, of)).collect();
    s.at("share_digests").is_all_bytes(&digests);
    let values: Vec<Vec<i32>> =
        header.outputs.iter().enumerate().map(|(i, o)| o.combine(&key.shape, &shares.iter().map(|of| &of[i][..]).collect::<Vec<_>>()).unwrap()).collect();
    s.at("values").each(values.len()).iter().zip(&values).for_each(|(x, v)| x.is_list(v));

    // What seat 2 posts
    s.at("he_header").is_record(&HeHeader::of(&header, 2, content_name(&header.encode())));
    let ranks = Committee::new(4, 1).unwrap().ranks_of(2);
    let content: Vec<u8> = ranks.iter().flat_map(|r| bytes[*r as usize].concat()).collect();
    s.at("he_share_content").is_bytes(&content);
    let items = ranks.iter().map(|r| (*r, digests[*r as usize])).collect();
    s.at("he_share").is_record(&HeShare { job: reference, seat: 2, header: header.digest(), items, content: content_name(&content) });
    s.at("he_result").is_record(&HeResult { job: reference, seat: 2, header: header.digest(), values });
    given
}
/// The proofs are not the reference's: what a good one opens is the statement, and an input that is to be left out has none.
fn job_inputs<'a>(pkid: &[u8; 32], given: &'a [(Contribution, Vec<u8>)], ok: &[bool]) -> Vec<Input<'a>> {
    let input = |((row, content), ok): (&'a (Contribution, Vec<u8>), &bool)| {
        Input { row: Some(row), content, proved: ok.then(|| statement(pkid, &row.ctid, &row.pred.id(), &row.ctx)) }
    };
    given.iter().zip(ok).map(input).collect()
}

#[test]
fn job_section() {
    let s = section("job");
    let key = check_key(&s.at("key"));
    let circuit = vec![
        Op::Sum { dst: 0 },
        Op::Input { dst: 1, index: 0 },
        Op::Scale { dst: 2, a: 1, k: -3 },
        Op::Add { dst: 3, a: 0, b: 2 },
        Op::Pmul { dst: 4, a: 1, plain: Operand::Inline(plain(Set::B12, T16, &[(1, 2)])) },
    ];
    let of = |register, j: &[u16]| JobOutput { of: Source::Register(register), j: j.to_vec() };
    let outputs = vec![of(0, &[0, 1, 2, 3]), of(3, &[0, 1]), of(4, &[2]), JobOutput { of: Source::Each, j: vec![1, 3] }];
    let given = check_job(&s, &key, None, circuit, outputs);
    for c in s.at("refused").items() {
        c.unchecked("what", "text");
        let job = Job::decode(&c.at("job").hex()).unwrap_or_else(|_| c.at("job").fail("the crate does not read the record"));
        let ok: Vec<bool> = c.at("ok").items().iter().map(At::flag).collect();
        let got = eval(&[0; 32], &job, &key.shape, &key.pk, None, &job_inputs(&key.pk.id(), &given, &ok));
        c.at("job").holds(got.is_err(), "the crate runs it");
    }

    // The same job with its plaintext by name: another record, and the same job once that is put in
    let (named, job) = (s.at("named"), Job::decode(&s.at("job").hex()).unwrap());
    let (name, content) = (named.at("name").text(), plain(Set::B12, T16, &[(1, 2)]).encode());
    named.at("content").is_bytes(&content);
    named.at("name").is(content_name(&content));
    let mut by_name = job.clone();
    let Some(Op::Pmul { plain, .. }) = by_name.circuit.last_mut() else { s.fail("its last operation is no pmul") };
    *plain = Operand::Content(name.into());
    named.at("job").is_record(&by_name);
    assert_eq!(by_name.resolve(|_| None), Ok(false));
    assert_eq!(by_name.resolve(|n| (n == name).then(|| content.clone())), Ok(true));
    named.at("job").holds(by_name == job, "with its plaintext put in it is another job");

    absent_rows(&s.at("absent"), &key, &given);

    let paths: Vec<Vec<u8>> = s.at("paths").items().iter().map(At::hex).collect();
    for c in s.at("prefixes").items() {
        // The map alone is no record, so it is read in a job
        let (map_of_it, asked) = (c.at("inputs").hex(), Val::Array(vec!["each".into(), Val::Array(vec![0u8.into()])]));
        let job = map(vec![
            ("v", 1u8.into()),
            ("kid", vec![0u8; 32].into()),
            ("inputs", decode(&map_of_it).unwrap()),
            ("circuit", Val::Array(vec![])),
            ("outputs", Val::Array(vec![asked])),
        ]);
        let Ok(Job { inputs: Inputs::Prefix { prefix, begins }, .. }) = Job::decode(&encode(&job)) else { c.fail("the crate reads no prefix") };
        let mut takes: Vec<_> = paths.iter().filter(|p| path_below(&prefix, begins.as_ref(), p).unwrap()).collect();
        takes.sort();
        c.at("takes").is_all_bytes(&takes);
    }
}

/// The first and the third input, and between them a path whose row is no `Contribution`. Whatever lies there, the header is the same.
fn absent_rows(s: &At, key: &Key, given: &[(Contribution, Vec<u8>)]) {
    let path = |steps: Vec<Val<'static>>| encode(&Val::Array(steps));
    let job = Job {
        kid: *key.pk.kid(),
        inputs: Inputs::List((0..3u8).map(|i| path(vec!["vote".into(), vec![i].into()])).collect()),
        circuit: vec![Op::Sum { dst: 0 }, Op::Input { dst: 1, index: 1 }],
        outputs: vec![
            JobOutput { of: Source::Register(0), j: vec![1, 3] },
            JobOutput { of: Source::Register(1), j: vec![0] },
            JobOutput { of: Source::Each, j: vec![1] },
        ],
    };
    s.at("job").is_record(&job);
    s.at("topic").is(scope().topic);
    let steps = path(vec!["job".into(), 8u8.into()]);
    s.at("path").is_bytes(&steps);
    let reference = job_ref(&scope().topic, &steps, &job.encode());
    s.at("job_ref").is_bytes(&reference);
    let rows = s.at("rows").each(3);
    rows[0].is_record(&given[0].0);
    rows[1].is("null");
    rows[2].is_record(&given[2].0);
    for c in s.at("cases").items() {
        c.unchecked("what", "text");
        let row = c.at("row");
        row.holds(row.v.is_null() || Contribution::decode(&row.hex()).is_err(), "the crate reads a Contribution");
        let mut inputs = job_inputs(&key.pk.id(), &given[..3], &[true; 3]);
        inputs[1] = Input { row: None, content: &[], proved: inputs[1].proved };
        let (header, _) = eval(&reference, &job, &key.shape, &key.pk, None, &inputs).unwrap();
        s.at("header").is_record(&header);
        s.at("header_digest").is_bytes(&header.digest());
        s.at("inputs_digest").is_bytes(&header.inputs_digest);
    }
}

#[test]
fn records_section() {
    let s = section("records");
    good_records(&s.at("good"));
    for c in s.at("refused").items() {
        let (b, why) = (c.at("bytes").hex(), c.at("why").text());
        fn refusal<R: Record>(b: &[u8]) -> Option<HeError> {
            R::decode(b).err()
        }
        let got = match c.at("record").text() {
            "HeConfig" => refusal::<HeConfig>(&b),
            "HeEpoch" => refusal::<HeEpoch>(&b),
            "HeCheck" => refusal::<HeCheck>(&b),
            "HeComplain" => refusal::<HeComplain>(&b),
            "HePass" => refusal::<HePass>(&b),
            "HeLack" => refusal::<HeLack>(&b),
            "KeyRequest" => refusal::<KeyRequest>(&b),
            "LabelRequest" => refusal::<LabelRequest>(&b),
            "HeSubsetMsg" => refusal::<HeSubsetMsg>(&b),
            "HeConfirm" => refusal::<HeConfirm>(&b),
            "HeDayRoot" => refusal::<HeDayRoot>(&b),
            "HeWant" => refusal::<HeWant>(&b),
            "HeReveal" => refusal::<HeReveal>(&b),
            "HeUnseal" => refusal::<HeUnseal>(&b),
            "HeHeader" => refusal::<HeHeader>(&b),
            "HeRefuse" => refusal::<HeRefuse>(&b),
            "HeResult" => refusal::<HeResult>(&b),
            "LkemCt" => refusal::<LkemCt>(&b),
            "Predicate" => refusal::<Predicate>(&b),
            "SecretKey" => refusal::<SecretKey>(&b),
            "Job" => refusal::<Job>(&b),
            other => c.fail(format_args!("nothing here reads a {other}")),
        };
        c.at("bytes").holds(got == Some(HeError::NotCanonical), &format!("must be refused ({why}), and the crate says {got:?}"));
    }
}
/// Every record is built here field by field from the values that the reference has in `records()`, so a field under another's name shows.
fn good_records(s: &At) {
    let (ep, c, d) = (epoch(), Committee::new(4, 1).unwrap(), |name: &str| seed(&format!("record/{name}")));
    let commits: Vec<_> = (0..).zip(&ep.seeds).map(|(r, x)| seed_commit(&ep.eid, r, x)).collect();
    let content = format!("cas:sha256-{}", hex(&d("content")));
    let ranked = |seat: u8, name: &str| -> Vec<(u32, [u8; 32])> { c.ranks_of(seat).into_iter().map(|r| (r, d(&format!("{name}/{r}")))).collect() };

    let path = |steps: Vec<Val<'static>>| encode(&Val::Array(steps));
    let team = scope().domain;

    let epoch = HeEpoch {
        number: 7,
        eid: ep.eid,
        f: 1,
        seats: ep.seats.clone(),
        start_day: 20454,
        days: 30,
        tail_days: 7,
        begins_ms: 20450 * DAY_MS,
        turn_ms: 600_000,
    };
    s.at("HeEpoch").is_record(&epoch);
    let windows = [("team", 60_000), ("shop", 10_000)].map(|(d, window_ms)| Windows { domain: d.into(), window_ms }).to_vec();
    s.at("HeConfig").is_record(&HeConfig { epochs: vec![epoch], windows });
    let dealt: Vec<u32> = (0..c.subsets()).filter(|r| c.first_dealer(*r) == 1).collect();
    let boxes = [0u8, 2, 3].into_iter().filter_map(|to| {
        let seeds: Vec<_> = dealt.iter().filter(|r| c.is_member(**r, to)).map(|r| ep.seeds[*r as usize]).collect();
        let coins = seed(&format!("coins/{to}"));
        (!seeds.is_empty()).then(|| (to, box_seal(&ep.eid, 1, to, &ep.seats[to as usize].ek, &coins, &seeds).unwrap()))
    });
    let boxes: Vec<(u8, Vec<u8>)> = boxes.collect();
    let (to, bx) = boxes[0].clone();
    s.at("HeDeal").is_record(&HeDeal { epoch: 7, seat: 1, deal: 0, commits: dealt.iter().map(|r| (*r, commits[*r as usize])).collect(), boxes });
    let seen = seen(&ep.eid, &c.ranks_of(2).iter().map(|r| commits[*r as usize]).collect::<Vec<_>>());
    s.at("HeCheck").is_record(&HeCheck { epoch: 7, seat: 2, seen });
    s.at("HeComplain").is_record(&HeComplain { epoch: 7, seat: 2, dealer: 1, deal: 0 });
    s.at("HeOpen").is_record(&HeOpen { epoch: 7, dealer: 1, deal: 0, to, coins: seed(&format!("coins/{to}")), bx });
    s.at("HePass/ranks").is_record(&HePass { epoch: 7, seat: 0, dealer: 1, on: PassOn::Ranks(dealt) });
    s.at("HePass/box").is_record(&HePass { epoch: 7, seat: 3, dealer: 1, on: PassOn::Box { deal: 0, to } });
    s.at("HeLack").is_record(&HeLack { epoch: 7, seat: 2, ranks: c.ranks_of(2)[..2].to_vec() });
    let bx = box_seal(&ep.eid, 3, 2, &ep.seats[2].ek, &seed("coins/hand"), &ep.seeds[..1]).unwrap();
    s.at("HeHand").is_record(&HeHand { epoch: 7, seat: 3, to: 2, ranks: vec![0], bx });

    let request = KeyRequest { nonce: d("nonce"), jobs: 9, life: 30 * DAY_MS, ..key_request(ep.eid, Set::B13, 1 << 24, "") };
    s.at("KeyRequest").is_record(&request);
    let row = Condition::Row { topic: "team/votes".into(), path: path(vec!["done".into(), 1u8.into()]), digest: row_digest(b"yes") };
    s.at("LabelRequest/row").is_record(&LabelRequest { cond: row, ..label_request(ep.eid, b"a label") });
    let until = Condition::Final { domain: team, at: 1_798_761_600_000 };
    s.at("LabelRequest/final").is_record(&LabelRequest { cond: until, ..label_request(ep.eid, b"a") });
    let pred = Predicate::Range { lo: -3, hi: 10, count: 3 };
    s.at("Contribution").is_record(&Contribution { ctx: d("ctx"), ctid: d("ct"), pred, cas: content.clone(), proof: content.clone() });
    s.at("Job/prefix").is_record(&Job {
        kid: d("kid"),
        inputs: Inputs::Prefix { prefix: path(vec!["vote".into()]), begins: None },
        circuit: vec![Op::Sum { dst: 0 }, Op::Pmul { dst: 1, a: 0, plain: Operand::Content(content.clone()) }, Op::Scale { dst: 1, a: 1, k: -3 }],
        outputs: vec![JobOutput { of: Source::Register(1), j: vec![0, 1, 300] }],
    });
    s.at("Job/list").is_record(&Job {
        kid: d("kid"),
        inputs: Inputs::List([b"a", b"b"].map(|x| path(vec!["vote".into(), x.to_vec().into()])).to_vec()),
        circuit: vec![Op::Input { dst: 0, index: 0 }, Op::Input { dst: 1, index: 1 }, Op::Mul { dst: 2, a: 0, b: 1 }, Op::Drop { dst: 65535, a: 2, count: 2 }],
        outputs: vec![JobOutput { of: Source::Register(65535), j: vec![7] }, JobOutput { of: Source::Each, j: vec![0] }],
    });
    let begins = |prefix, begins| Job {
        kid: d("kid"),
        inputs: Inputs::Prefix { prefix: path(prefix), begins: Some(begins) },
        circuit: vec![Op::Sum { dst: 0 }],
        outputs: vec![JobOutput { of: Source::Register(0), j: vec![0] }],
    };
    s.at("Job/begins-text").is_record(&begins(vec![], Begins::Text("cast/1/".into())));
    s.at("Job/begins-bytes").is_record(&begins(vec!["bid".into()], Begins::Bytes(vec![0xff, 0])));
    s.at("Job/each").is_record(&Job {
        kid: d("kid"),
        inputs: Inputs::Prefix { prefix: path(vec!["bid".into()]), begins: None },
        circuit: vec![],
        outputs: vec![JobOutput { of: Source::Each, j: vec![3, 4, 5] }],
    });

    let job_path = path(vec!["job".into(), 7u8.into()]);
    s.at("HeSeen").is_record(&HeSeen { seat: 1, kind: "job".into(), domain: "team".into(), topic: "team/votes".into(), path: job_path, row: d("row").to_vec() });
    s.at("HeSubsetMsg").is_record(&HeSubsetMsg { kind: "lk-part".into(), reference: d("lid"), seat: 1, items: ranked(1, "digest"), content: content.clone() });
    s.at("HeConfirm").is_record(&HeConfirm { kind: "rkg1".into(), reference: d("kid"), seat: 3, digest: d("sum"), content: content.clone() });
    s.at("HeDayRoot").is_record(&HeDayRoot { epoch: 7, seat: 3, domain: team, window_ms: 10_000, day: 20454, root: d("root") });
    s.at("HeWant").is_record(&HeWant { domain: team, window_ms: 10_000, day: 20454, window: 8639 });
    let mut lids = [d("lid"), d("lid/2")];
    lids.sort();
    s.at("HeReveal").is_record(&HeReveal { seat: 0, labels: lids.iter().map(|lid| (*lid, ranked(0, "seed"))).collect() });
    let kem = LkemCt { lid: d("lid"), c1: vec![0; 3328], c0: vec![0; 832] };
    s.at("HeUnseal").is_record(&HeUnseal { kems: vec![kem.clone(), LkemCt { lid: d("lid/2"), ..kem.clone() }] });
    let post = HeHeader { job: d("job"), seat: 2, header: d("header"), content: content.clone(), inputs: 9, included: 8, bits: vec![0xfd, 1], coefficients: 6 };
    s.at("HeHeader").is_record(&post);
    s.at("HeRefuse").is_record(&HeRefuse { job: d("job"), seat: 2 });
    s.at("HeShare").is_record(&HeShare { job: d("job"), seat: 1, header: d("header"), items: ranked(1, "digest"), content });
    s.at("HeResult").is_record(&HeResult { job: d("job"), seat: 2, header: d("header"), values: vec![vec![1, -2, 65535, -32768]] });
    s.at("LkemCt").is_record(&kem);
    s.at("SealedPayload").is_record(&SealedPayload { day: 20454, window: 2, kem, body: d("body").to_vec() });
    s.at("WindowOpen").is_record(&WindowOpen { day: 20454, window: 2, seeds: (0..4).map(|r| d(&format!("seed/{r}"))).collect() });
    s.at("JobHeader").is_record(&JobHeader {
        job: d("job"),
        kid: d("kid"),
        inputs: 9,
        included: 8,
        inputs_digest: d("in"),
        bits: vec![0xfd, 1],
        outputs: vec![OutputHeader { ctid: d("ct/0"), nu: Nu(1_553_412), level: 4, signed: true, j: vec![0, 5], c0: (1..=8).collect() }],
    });
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// §10.4

fn match_shape(x: &At) -> MatchShape {
    MatchShape { t: x.at("t").num(), d: x.at("d").num(), blocks: x.at("blocks").num(), most: x.at("most").num(), query_most: x.at("queryMost").num() }
}
/// The reference's record of another key's query, changed in one field of the public key, which the crate cannot even build.
fn with_pk_field(query: &MatchQuery, key: &str, value: Val<'static>) -> Vec<u8> {
    let pk = query.pk.encode();
    let mut fields = Fields::of(decode(&pk).unwrap()).unwrap();
    let names = ["v", "set", "t", "s", "kid", "b"];
    let mut out: Vec<(&str, Val)> = names.iter().map(|n| (*n, fields.take(n).unwrap())).collect();
    out.iter_mut().filter(|(n, _)| *n == key).for_each(|(_, v)| *v = value.clone());
    let pk = encode(&map(out));
    encode(&map(vec![("v", 1u8.into()), ("pk", pk.into()), ("ct", query.ct.encode().into())]))
}

#[test]
fn matching_section() {
    let s = section("matching");
    let shapes: Vec<MatchShape> = s.at("shapes").items().iter().map(|x| {
        let shape = match_shape(x);
        let b = shape.bounds().unwrap_or_else(|_| x.fail("the crate refuses this shape"));
        x.at("bytes").is_bytes(&shape.encode());
        x.at("x").is(b.x);
        x.at("room").is(b.room);
        x.at("flood").is(b.flood);
        shape
    }).collect();
    for x in s.at("refused_shapes").items() {
        x.holds(match_shape(&x).bounds().is_err(), "the crate takes a shape that the reference refuses");
        x.unchecked("why", "for people");
    }
    for x in s.at("flood").items() {
        let (b, key, k): (u128, [u8; 32], u16) = (x.at("b").num(), x.at("key").fixed(), x.at("k").num());
        x.at("value").is(matching::flood(b, &mut prf_xof(&key, "match-flood", &k.to_le_bytes())));
        x.unchecked("rejected_first", "says which case it is");
    }

    let mut made = Vec::new();
    for c in s.at("cases").items() {
        let at: usize = c.at("shape").num();
        let shape = shapes[at];
        let (sk, pk) = single_keygen(Set::B12, shape.t, &c.at("seed").fixed()).unwrap();
        c.at("secret_key").is_bytes(&sk.encode());
        c.at("kid").is_bytes(pk.kid());
        c.at("public_key").is_record(&pk);
        let (q, items): (Vec<i32>, Vec<i32>) = (c.at("q").nums(), c.at("items").nums());
        let query = matching::ask(&pk, &shape, &q, &c.at("enc_seed").fixed()).unwrap();
        c.at("query").is_bytes(&query.encode());
        let asked: Vec<u32> = c.at("asked").nums();
        let answers = matching::answer(&shape, &query, &items, &asked, &c.at("coins").fixed()).unwrap();
        let opened = matching::open(sk.clone(), &shape, &answers, &asked).unwrap();
        let want = c.at("answers");
        let bounds = shape.bounds().unwrap();
        for ((w, a), (score, noise)) in want.each(answers.len()).iter().zip(&answers).zip(opened) {
            let i: u32 = w.at("i").num();
            w.at("k").is(a.k);
            w.at("flood").is(matching::flood(bounds.flood, &mut prf_xof(&c.at("coins").fixed(), "match-flood", &a.k.to_le_bytes())));
            w.at("bytes").is_bytes(&a.encode());
            w.holds(MatchAnswer::decode(&a.encode()).as_ref() == Ok(a), "the crate does not read its answer back");
            w.at("score").is(score);
            w.at("noise").is(noise);
            let d = shape.d as usize;
            let dot: i64 = q.iter().zip(&items[i as usize * d..(i as usize + 1) * d]).map(|(x, y)| *x as i64 * *y as i64).sum();
            w.holds(score == dot, "the score is not the dot product");
        }
        made.push((shape, sk, pk, q, query, items));
    }

    // Queries that the answerer refuses, each made again here
    let (_, _, pk0, _, query0, _) = made[0].clone();
    let (shape1, sk1, pk1, q1, query1, items1) = made[1].clone();
    let (_, other) = single_keygen(Set::B12, shape1.t, &seed("match/other")).unwrap();
    let reversed: Vec<i32> = q1.iter().rev().copied().collect();
    let foreign = encrypt(&other, &Plaintext::new(Set::B12, shape1.t, &reversed).unwrap(), &seed("match/enc/1")).unwrap();
    let mut plus = query1.clone();
    plus.ct.nu = Nu(plus.ct.nu.0 + 1);
    let encoded = query1.encode();
    let mut extra = Fields::of(decode(&encoded).unwrap()).unwrap();
    let extra = encode(&map(vec![("v", 1u8.into()), ("pk", extra.take("pk").unwrap()), ("ct", extra.take("ct").unwrap()), ("x", 0u8.into())]));
    let remade: Vec<(usize, Vec<u8>)> = vec![
        (1, plus.encode()),
        (0, MatchQuery { pk: pk0.clone(), ct: mod_switch(&query0.ct, 1).unwrap() }.encode()),
        (1, MatchQuery { pk: pk1.clone(), ct: foreign }.encode()),
        (1, query0.encode()),
        (1, with_pk_field(&query1, "s", 4u8.into())),
        (1, [&query1.encode()[..], &[0]].concat()),
        (1, extra),
    ];
    for (x, (at, bytes)) in s.at("refused_queries").each(remade.len()).iter().zip(remade) {
        x.at("shape").is(at);
        x.at("bytes").is_bytes(&bytes);
        let taken = MatchQuery::decode(&bytes).and_then(|q| matching::check_query(&shapes[at], &q));
        x.holds(taken.is_err(), "the crate takes a query that the reference refuses");
        x.unchecked("why", "for people");
    }

    // The query that the text's attack makes: (0, 1), which decrypts to s
    let c = s.at("crafted");
    let mut one = Poly::lift(Set::B12, 4, &[1i64]);
    ntt(&mut one);
    let crafted = MatchQuery { ct: Ciphertext { c0: Poly::zero(Set::B12, 4, true), c1: one, ..query1.ct.clone() }, ..query1.clone() };
    c.at("query").is_bytes(&crafted.encode());
    let answers = matching::answer(&shape1, &crafted, &items1, &[0], &c.at("coins").fixed()).unwrap();
    c.at("answer").is_bytes(&answers[0].encode());
    let opened = matching::open(sk1, &shape1, &answers, &[0]).unwrap();
    c.at("score").is(opened[0].0);
    c.at("noise").is(opened[0].1);
    c.unchecked("plain_product_would_show", "tests/matching.rs shows it with the crate");

    let row = |x: &At| if x.v.is_null() { None } else { Some(MatchTally { period: x.at("period").num(), used: x.at("used").num() }) };
    for x in s.at("tally").items() {
        let got = matching::take(row(&x.at("tally")), x.at("period").num(), x.at("cap").num(), x.at("count").num());
        let want = row(&x.at("out"));
        x.holds(got.ok() == want, "the crate counts otherwise");
    }
}
