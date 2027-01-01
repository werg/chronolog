//! The laws of `drawn` and `next_seat` on made-up pools, each against a slow and obvious reckoning, and the tables of the two documents against `risk`.
use chronolog_draw::{groups, drawn, in_order, key_of, next_seat, of_one_provider, ordered, part, place, risk, risk_of_run, Key, Stand, ONE, PEOPLE};

struct Dice(u64);
impl Dice {
    fn next(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % below
    }
}
fn small(n: usize) -> Key { Key { high: 0, low: n as u128 } }
fn seed(n: u64) -> [u8; 32] { let mut s = [0; 32]; s[..8].copy_from_slice(&n.to_be_bytes()); s }
/// People 1 to `people`, each at one of `providers`, where the seed puts them.
fn pool(dice: &mut Dice, round: u64, people: usize, providers: usize) -> Vec<Stand> {
    (1..=people).map(|n| Stand { place: place(&seed(round), "steady", &n.to_string()), name: small(n), provider: small(dice.next(providers)) }).collect()
}

/// §6.3 (3) word for word: one person after the other into the first group with room. Groups that aren't full are dropped.
fn one_by_one(pool: &[Stand], n: usize, k: usize, many: usize) -> Vec<Vec<Stand>> {
    let mut of: Vec<Vec<Stand>> = vec![vec![]; many];
    for s in pool {
        if let Some(g) = of.iter_mut().find(|g| g.len() < n && g.iter().filter(|o| o.provider == s.provider).count() < (k - 1) / 2) { g.push(*s) }
    }
    of.retain(|g| g.len() == n);
    of
}

#[test]
fn places_are_those_of_the_members_draw() {
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    let hex = |k: Key| format!("{:032x}{:032x}", k.high, k.low);
    // Made by `keyed` as member-draw.ts writes it, in another language
    assert_eq!(hex(place(&seed, "steady", &"a".repeat(64))), "acfa1c32d6e2a78422e0050f3126482623e128c66a19cc9d5c6c8adb5a611c94");
    assert_eq!(hex(place(&seed, "short", "anna")), "41cba315583a9f343a4ba37b2f9840f057f821568696e734a3cae06c724f18fb");
    assert_eq!(hex(key_of(seed)), "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
}

#[test]
fn an_hour_is_what_the_document_says() {
    let mut dice = Dice(7);
    let mut full = 0;
    for round in 0..300 {
        let (people, providers) = (dice.next(160), 1 + dice.next(20));
        let (c, spare, many) = (2 + dice.next(6), dice.next(4), 1 + dice.next(6));
        let (n, k) = (2 * c + 1 + spare, c + 1);
        let mut all = pool(&mut dice, round, people, providers);
        let hour = groups(in_order(all.clone()), n, k, many);
        assert_eq!(hour.groups, one_by_one(&in_order(all.clone()), n, k, many));
        full += hour.groups.len();
        // Each person sits once or is left, and no provider has half of what can read
        let mut names: Vec<_> = hour.groups.iter().flatten().chain(&hour.rest).map(|s| s.name.low).collect();
        names.sort();
        assert_eq!(names, (1..=people as u128).collect::<Vec<_>>());
        assert!(ordered(&hour.rest));
        for g in &hour.groups {
            for s in g { assert!(2 * g.iter().filter(|o| o.provider == s.provider).count() < k) }
        }
        // In whatever order the log lists them
        for i in (1..all.len()).rev() { all.swap(i, dice.next(i + 1)) }
        assert_eq!(groups(in_order(all), n, k, many), hour);
    }
    assert!(full > 300, "too few groups to say anything: {full}");
}

#[test]
fn a_seat_goes_to_the_first_who_may() {
    let mut dice = Dice(11);
    let (mut some, mut none) = (0, 0);
    for round in 0..300 {
        let (people, providers) = (8 + dice.next(24), 1 + dice.next(8));
        let Some(mut d) = drawn(&in_order(pool(&mut dice, round, people, providers)), 7, 5) else { continue };
        let mut gone = vec![];
        for _ in 0..4 {
            gone.push(d.sits.remove(dice.next(d.sits.len())).name);
            let found = next_seat(&d.rest, &d.sits, &gone, 5);
            let same = |s: &Stand| d.sits.iter().filter(|o| o.provider == s.provider).count();
            assert_eq!(found, d.rest.iter().position(|s| !gone.contains(&s.name) && same(s) < 2));
            match found { Some(i) => { some += 1; d.sits.push(d.rest.remove(i)) } None => none += 1 }
        }
    }
    assert!(some > 100 && none > 5, "{some} {none}");
}

#[test]
fn who_left_or_sits_there_is_not_taken_again() {
    let at = |n, name, provider| Stand { place: small(n), name: small(name), provider: small(provider) };
    let pool = [at(1, 1, 1), at(2, 2, 2), at(3, 3, 3)];
    assert_eq!(next_seat(&pool, &[at(0, 1, 9)], &[small(2)], 5), Some(2));
    assert_eq!(next_seat(&pool, &[at(0, 1, 9)], &[small(2), small(3)], 5), None);
    // The same name at another place: one seat still
    assert_eq!(drawn(&[at(1, 1, 1), at(2, 1, 2), at(3, 3, 3)], 2, 5).unwrap().sits, [at(1, 1, 1), at(3, 3, 3)]);
}

#[test]
fn a_pool_out_of_order_draws_nobody() {
    let at = |n| Stand { place: small(n), name: small(n), provider: small(n) };
    for pool in [[at(1), at(3), at(2), at(4)], [at(1), at(2), at(2), at(3)]] {
        assert!(!ordered(&pool));
        assert_eq!(drawn(&pool, 3, 3), None);
        assert_eq!(next_seat(&pool, &[], &[], 3), None);
        assert!(groups(pool.to_vec(), 3, 3, 2).groups.is_empty());
    }
    assert_eq!([0, 1, 2, 3, 4, 5, 14].map(of_one_provider), [0, 0, 0, 1, 1, 2, 6]);
}

/// Every order of six people counts once. So many groups can read as `risk` says.
#[test]
fn groups_are_as_bad_as_the_risk_says() {
    fn orders(left: Vec<usize>, so_far: Vec<usize>, each: &mut impl FnMut(&[usize])) {
        if left.is_empty() { return each(&so_far) }
        for i in 0..left.len() {
            let (mut l, mut s) = (left.clone(), so_far.clone());
            s.push(l.remove(i));
            orders(l, s, each);
        }
    }
    for bad in 0..=6 {
        for (n, k) in [(3, 3), (4, 3), (5, 3), (5, 4), (5, 5)] {
            let (mut read, mut all) = (0u128, 0u128);
            orders((1..=6).collect(), vec![], &mut |order| {
                let pool: Vec<_> = order.iter().enumerate().map(|(i, &who)| Stand { place: small(i), name: small(who), provider: small(who) }).collect();
                let d = drawn(&pool, n, k).unwrap();
                all += 1;
                if d.sits.iter().filter(|s| s.name.low <= bad as u128).count() >= k { read += 1 }
            });
            let says = risk(n, k, 6, bad);
            assert!(says * all >= read * ONE && says * all <= read * ONE + n as u128 * all, "{bad} {n} {k}");
        }
    }
}

/// What `risk` doesn't count, as the head of the crate says: all honest people are at one provider, so its limit hands the other seats to the liars.
#[test]
fn the_limit_can_favour_liars() {
    let mut read = 0;
    for round in 0..200 {
        let all = (1..=300).map(|n| Stand { place: place(&seed(round), "steady", &n.to_string()), name: small(n), provider: small(if n <= 30 { n } else { 0 }) });
        let d = drawn(&in_order(all.collect()), 31, 14).unwrap();
        if d.sits.iter().filter(|s| s.name.low <= 30).count() >= 14 { read += 1 }
    }
    assert_eq!(read, 200);
    assert!(risk(31, 14, 300, 30) < ONE / 1_000_000);
}

fn ways(n: u128, k: u128) -> u128 { if k > n { 0 } else { (0..k).fold(1, |w, i| w * (n - i) / (i + 1)) } }
#[test]
fn risk_is_the_share_of_groups_rounded_up() {
    for awake in 0..=14usize {
        for bad in 0..=awake {
            for n in 0..=awake {
                for k in 0..=n + 1 {
                    let read: u128 = (k..=n).map(|i| ways(bad as u128, i as u128) * ways((awake - bad) as u128, (n - i) as u128)).sum();
                    let (says, all) = (risk(n, k, awake, bad), ways(awake as u128, n as u128));
                    assert!(says <= ONE && says * all >= read * ONE && says * all <= read * ONE + n as u128 * all, "{n} {k} {awake} {bad}");
                }
            }
        }
    }
    // What can't be reckoned is one
    for (n, k, awake, bad) in [(5, 3, 4, 1), (5, 3, 9, 10), (1_025, 3, 9_999, 1), (3, 2, PEOPLE + 1, 1)] { assert_eq!(risk(n, k, awake, bad), ONE) }
}

#[test]
fn redos_and_new_seats_add_to_it() {
    let once = risk(31, 14, 1_000, 50);
    assert_eq!(risk_of_run(31, 14, 1_000, 50, 0, 0), once);
    assert_eq!(risk_of_run(31, 14, 1_000, 50, 2, 0), 3 * once);
    assert_eq!(risk_of_run(31, 14, 1_000, 50, 2, 7), 3 * risk(38, 14, 1_000, 50));
    assert!(risk(38, 14, 1_000, 50) > once);
    assert_eq!(risk_of_run(31, 14, 1_000, 500, u32::MAX, 0), ONE);
    assert_eq!(risk_of_run(31, 14, 1_000, 50, 0, usize::MAX), ONE);
    assert_eq!([part(1_000, 5), part(1_001, 5), part(1, 1), part(0, 20), part(u32::MAX, 100)], [50, 51, 1, 0, u32::MAX as u64]);
}

// ---- The tables of the documents, cell by cell ----

/// The rows of the tables between a heading and the next one. Bold doesn't count.
fn rows(doc: &str, heading: &str) -> Vec<Vec<String>> {
    let text = std::fs::read_to_string(format!("{}/../../../docs/{doc}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let from = text.split(&format!("\n{heading} ")).nth(1).unwrap_or_else(|| panic!("{doc} has no {heading}"));
    let part = from.split("\n#").next().unwrap();
    part.lines().filter(|l| l.starts_with("| ")).map(|l| l.replace('*', "").trim_matches('|').split('|').map(|c| c.trim().to_string()).collect()).collect()
}
/// A number in a table: `1.1·10^-9` or `0.34`. What was calculated has to be it, to its last digit.
fn is(cell: &str, x: f64) {
    let (digits, ten) = cell.split_once("·10^").unwrap_or((cell, "0"));
    let after = digits.split_once('.').map_or(0, |(_, d)| d.len() as i32);
    let scale = 10f64.powi(ten.parse().unwrap());
    let says = digits.parse::<f64>().unwrap() * scale;
    assert!((says - x).abs() <= 0.51 * scale * 10f64.powi(-after), "the document says {cell}, and it is {x:e}");
}
fn chance(x: u128) -> f64 { x as f64 / ONE as f64 }
/// In so large a pool it makes no difference whether people are put back.
fn of_many(n: usize, k: usize, percent: usize) -> f64 { chance(risk(n, k, PEOPLE, PEOPLE / 100 * percent)) }

#[test]
fn the_shapes_of_6_1() {
    let table: Vec<_> = rows("PRIVATE_COMPUTE_PHASE2-4.md", "### 6.1").into_iter().filter(|r| r[0].starts_with(|c: char| c.is_ascii_digit())).collect();
    assert_eq!(table.len(), 5);
    for row in table {
        let shape: Vec<usize> = row[0].split(", ").map(|n| n.split(' ').next().unwrap().parse().unwrap()).collect();
        let (n, c) = (shape[0], shape[1]);
        assert_eq!(n, 2 * c + 1 + shape[2]);
        for (i, percent) in [(1, 5), (2, 10), (3, 20)] { is(&row[i], of_many(n, c + 1, percent)) }
        // Enough seats there: `2c + 1` or more of them, each up that often
        for (i, percent) in [(4, 90), (5, 95)] { is(&row[i], of_many(n, 2 * c + 1, percent)) }
    }
}
#[test]
fn the_risk_of_6_2() {
    let table: Vec<_> = rows("PRIVATE_COMPUTE_PHASE2-4.md", "### 6.2").into_iter().filter(|r| r[0].ends_with(",000")).collect();
    assert_eq!(table.len(), 4);
    for row in table {
        let (enrolled, up): (u32, usize) = (row[0].replace(',', "").parse().unwrap(), row[1].trim_end_matches('%').parse().unwrap());
        for (i, percent) in [(2, 5), (3, 10), (4, 20)] {
            let bad = part(enrolled, percent) as usize;
            is(&row[i], chance(risk(31, 14, bad + (enrolled as usize - bad) * up / 100, bad)))
        }
    }
}
#[test]
fn the_tables_of_the_design() {
    let doc = "PRIVATE_COMPUTE.md";
    let sizes: Vec<_> = rows(doc, "### 6.1").into_iter().filter(|r| r[0].contains("`t = ")).collect();
    assert_eq!(sizes.len(), 6);
    for row in sizes {
        let (n, t) = row[0].split_once(", `t = ").unwrap();
        let (n, t): (usize, usize) = (n.parse().unwrap(), t.split('`').next().unwrap().parse().unwrap());
        for (i, percent) in [(1, 1), (2, 5), (3, 10), (4, 20)] { is(&row[i], of_many(n, t + 1, percent)) }
    }
    // The head of a table says `k`-of-`n`, in words
    let shape = |cell: &str| cell.split_once("-of-").and_then(|(k, n)| Some((n.parse::<usize>().ok()?, k.parse::<usize>().ok()?)));
    let levers: Vec<_> = rows(doc, "### 12.1").into_iter().filter_map(|r| shape(&r[0]).map(|s| (s, r))).collect();
    assert_eq!(levers.len(), 7);
    for ((n, k), row) in levers {
        for (i, percent) in [(1, 5), (2, 10), (3, 20), (4, 30)] { is(&row[i], of_many(n, k, percent)) }
    }
    let kept: Vec<_> = rows(doc, "### 12.4").into_iter().filter_map(|r| shape(&r[0]).map(|s| (s, r))).collect();
    assert_eq!(kept.len(), 3);
    for ((n, k), row) in kept {
        let once = of_many(n, k, 20);
        for (i, draws) in [(1, 1), (2, 52), (3, 720), (4, 8_760)] { is(&row[i], 1.0 - (1.0 - once).powi(draws)) }
    }
    // §12.4 (2): one seat more, where the others lack just one. §12.7: more seats at the same threshold
    is("4·10^-4", 0.2 * (of_many(20, 10, 20) - of_many(20, 11, 20)));
    is("5.6·10^-3", of_many(25, 11, 20));
}
