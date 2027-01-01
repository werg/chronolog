//! A seat (docs/PROOFS_BY_DESIGN.md §3.1): two digests in one record of the list. One half is for proofs without a name, the other is a small tree of
//! salted slots, of which somebody who shows a right by name opens two. All numbers little-endian, times in minutes since 1970.
use chronolog_tree::{hash, layout};
use std::sync::LazyLock;

type Digest = [u8; 32];
fn key(name: &str) -> Digest { *blake3::hash(format!("chronolog/state-tree/v1/{name}").as_bytes()).as_bytes() }
macro_rules! uses { ($($name:ident = $text:literal),*) => { $(pub static $name: LazyLock<Digest> = LazyLock::new(|| key($text));)* } }
uses!(SELF = "seat-self", SEED = "seat-seed", SALT = "seat-salt", COHORT = "seat-cohort", DEVICE = "seat-device", EMPTY = "seat-empty", INNER = "seat-inner", VACANT = "vacant", CHANGING = "changing", LASTING = "lasting");
pub const NO_END: u32 = u32::MAX;
/// The fewest slots a seat has; twice as many whenever they do not suffice.
pub const SLOTS: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Slot { Device(Digest), Cohort { number: u32, until: u32 } }

fn block(first: &Digest, rest: &[&[u8]]) -> [u8; 64] {
    let mut b = [0; 64];
    b[..32].copy_from_slice(first);
    let rest = rest.concat();
    b[32..32 + rest.len()].copy_from_slice(&rest);
    b
}
/// The seed of all salts of one seat: from the fact that last wrote its slots. Whoever knows it can try out every slot; whoever knows a salt, only that slot.
pub fn seed(fact: &Digest, seat: u32) -> Digest { hash::node(&SEED, &block(fact, &[&seat.to_le_bytes()])) }
pub fn salt(seed: &Digest, slot: u32) -> Digest { hash::node(&SALT, &block(seed, &[&slot.to_le_bytes()])) }
/// What stands where no secret counts.
pub fn vacant(before: &Digest, fact: &Digest) -> Digest { hash::pair(&VACANT, before, fact) }
pub fn slot(salt: &Digest, content: Option<&Slot>) -> Digest {
    match content {
        Some(Slot::Device(id)) => hash::pair(&DEVICE, salt, id),
        Some(Slot::Cohort { number, until }) => hash::node(&COHORT, &block(salt, &[&number.to_le_bytes(), &until.to_le_bytes()])),
        None => hash::node(&EMPTY, &block(salt, &[])),
    }
}
/// The slots of a seat, devices first, each kind in ascending order; empty ones up to a power of two. Sorted by digest, so a place says nothing.
pub fn slots(fact: &Digest, seat: u32, devices: &[Digest], cohorts: &[(u32, u32)]) -> Vec<(Digest, Digest, Option<Slot>)> {
    let (mut devices, mut cohorts) = (devices.to_vec(), cohorts.to_vec());
    devices.sort();
    cohorts.sort();
    let contents: Vec<Slot> = devices.into_iter().map(Slot::Device).chain(cohorts.into_iter().map(|(number, until)| Slot::Cohort { number, until })).collect();
    let seed = seed(fact, seat);
    let count = contents.len().max(SLOTS).next_power_of_two();
    let mut all: Vec<_> = (0..count).map(|i| { let s = salt(&seed, i as u32); (slot(&s, contents.get(i)), s, contents.get(i).copied()) }).collect();
    all.sort_by_key(|x| x.0);
    all
}
/// The half shown by name, and for each slot the digests beside its way up.
pub fn shown_half(slots: &[(Digest, Digest, Option<Slot>)]) -> (Digest, Vec<Vec<Digest>>) {
    let mut row: Vec<Digest> = slots.iter().map(|x| x.0).collect();
    let mut ways = vec![vec![]; row.len()];
    let mut level = 0;
    while row.len() > 1 {
        for (i, way) in ways.iter_mut().enumerate() { way.push(row[(i >> level) ^ 1]); }
        row = row.chunks(2).map(|c| hash::pair(&INNER, &c[0], &c[1])).collect();
        level += 1;
    }
    (row[0], ways)
}
/// The 64 bytes in the list.
pub fn record(unnamed: &[u8; 64], shown: &Digest) -> [u8; 64] { block(&hash::node(&SELF, unnamed), &[shown]) }

/// The rows of `count` people, written into a tree that has them already, as when a big group gets its number (`what` 0: only the half without a name
/// changes; 1: with 4 slots made anew; 2: with 8). Milliseconds, without the first building of the tree.
#[cfg(feature = "trial")]
pub fn bulk(count: u32, what: u32) -> f64 {
    use chronolog_tree::{Edit, Store, What};
    let fact = |n: u8| -> Digest { [n; 32] };
    let cohorts: Vec<(u32, u32)> = (0..if what == 2 { 6 } else { 2 }).map(|c| (c, NO_END)).collect();
    let device = |n: u32| { let mut d = fact(9); d[..4].copy_from_slice(&n.to_le_bytes()); d };
    let half = |n: u32, f: u8| shown_half(&slots(&fact(f), n, &[device(n)], &cohorts)).0;
    let own = |n: u32, bits: u64| { let mut r = [0; 64]; r[..32].copy_from_slice(&device(n)); r[32..40].copy_from_slice(&bits.to_le_bytes()); r };
    let paths: Vec<Vec<Vec<u8>>> = (0..count).map(|n| vec![layout::text("seats"), layout::number(n as i64)]).collect();
    let edit = |store: &mut Store, tree, rows: &[[u8; 64]]| {
        let edits: Vec<Edit> = paths.iter().zip(rows).map(|(path, r)| Edit { path, what: What::Record(r) }).collect();
        store.edit(tree, &edits, None).unwrap()
    };
    let halves: Vec<Digest> = (0..count).map(|n| half(n, 1)).collect();
    let mut store = Store::new();
    let empty = store.build(&[0xa1, 0x65, b's', b'e', b'a', b't', b's', 0x80], None).unwrap();
    let before: Vec<_> = (0..count).map(|n| record(&own(n, 1), &halves[n as usize])).collect();
    let tree = edit(&mut store, empty, &before);
    let t = std::time::Instant::now();
    let after: Vec<_> = (0..count).map(|n| record(&own(n, 3), &if what == 0 { halves[n as usize] } else { half(n, 2) })).collect();
    let tree = edit(&mut store, tree, &after);
    let ms = t.elapsed().as_secs_f64() * 1e3;
    assert_ne!(store.digest(tree), store.digest(empty));
    ms
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
/// Vectors for whoever builds this elsewhere, as JSON.
pub fn vectors() -> String {
    let id = |n: u8| -> Digest { *blake3::hash(&[n]).as_bytes() };
    let mut out = vec![];
    for (seat, devices, cohorts) in [
        (0u32, vec![id(1)], vec![(7u32, NO_END)]),
        (5, vec![id(2), id(1)], vec![(300, 29_800_000), (7, NO_END)]),
        (5, vec![id(2), id(1)], vec![(300, 29_800_000), (7, NO_END), (8, NO_END)]),
        (70_000, vec![], vec![]),
    ] {
        let fact = id(100 + out.len() as u8);
        let all = slots(&fact, seat, &devices, &cohorts);
        let (shown, ways) = shown_half(&all);
        let slot = if cohorts.is_empty() { vacant(&[0; 32], &fact) } else { crate::list::commitment(&id(50), &id(51)) };
        let mut unnamed = crate::list::seat(&id(50), &id(51), 0b10, 0b100, 29_800_000, 29_000_000, 28_000_000);
        unnamed[..32].copy_from_slice(&slot);
        let both = record(&unnamed, &shown);
        out.push(format!(r#"  {{"fact":"{}","seat":{seat},"devices":[{}],"cohorts":[{}],"seed":"{}","slots":[{}],"shown":"{}","unnamed":"{}","record":"{}","digest":"{}"}}"#,
            hex(&fact), devices.iter().map(|d| format!("\"{}\"", hex(d))).collect::<Vec<_>>().join(","), cohorts.iter().map(|(n, u)| format!("[{n},{u}]")).collect::<Vec<_>>().join(","),
            hex(&seed(&fact, seat)), all.iter().zip(&ways).map(|((d, s, c), w)| format!(r#"{{"digest":"{}","salt":"{}","is":"{}","beside":[{}]}}"#, hex(d), hex(s),
                match c { None => "empty".into(), Some(Slot::Device(d)) => format!("device {}", hex(d)), Some(Slot::Cohort { number, until }) => format!("cohort {number} {until}") },
                w.iter().map(|x| format!("\"{}\"", hex(x))).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(","),
            hex(&shown), hex(&unnamed), hex(&both), hex(&layout::record(&both))));
    }
    let keys = [("seat-self", &SELF), ("seat-seed", &SEED), ("seat-salt", &SALT), ("seat-cohort", &COHORT), ("seat-device", &DEVICE), ("seat-empty", &EMPTY), ("seat-inner", &INNER), ("vacant", &VACANT), ("lasting", &LASTING)];
    format!("{{\"keys\":{{{}}},\n\"seats\":[\n{}\n]}}\n", keys.iter().map(|(n, k)| format!("\"{n}\":\"{}\"", hex(&***k))).collect::<Vec<_>>().join(","), out.join(",\n"))
}
