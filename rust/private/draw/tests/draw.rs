//! The laws of `drawn` and `next_seat` on made-up pools, each against a slow and obvious reckoning, and the tables of the two documents against `risk`.
// Tables of chances, walked by their places
#![allow(clippy::type_complexity, clippy::needless_range_loop)]

use chronolog_draw::{adds, drawn, groups, in_order, key_of, next_seat, of_one_provider, ordered, part, parts, place, risk, risk_of, Key, Part, Stand, ONE, PEOPLE};
use std::collections::{BTreeMap, HashMap};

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

/// Calls `each` with every order of them.
fn orders(left: Vec<usize>, so_far: Vec<usize>, each: &mut impl FnMut(&[usize])) {
    if left.is_empty() { return each(&so_far) }
    for i in 0..left.len() {
        let (mut l, mut s) = (left.clone(), so_far.clone());
        s.push(l.remove(i));
        orders(l, s, each);
    }
}

/// Every order of six people counts once. So many groups can read as `risk` says, where all have a provider of their own.
#[test]
fn groups_are_as_bad_as_the_risk_says() {
    for bad in 0..=6 {
        for (n, k) in [(3, 3), (4, 3), (5, 3), (5, 4), (5, 5)] {
            let (mut read, mut all) = (0u128, 0u128);
            orders((1..=6).collect(), vec![], &mut |order| {
                let pool: Vec<_> = order.iter().enumerate().map(|(i, &who)| Stand { place: small(i), name: small(who), provider: small(who) }).collect();
                let d = drawn(&pool, n, k).unwrap();
                assert_eq!(parts(&pool, &d.sits, k, 0), [Part { people: 6, seats: n }]);
                all += 1;
                if d.sits.iter().filter(|s| s.name.low <= bad as u128).count() >= k { read += 1 }
            });
            let says = risk(n, k, 6, bad);
            assert!(says * all >= read * ONE && says * all <= read * ONE + n as u128 * all, "{bad} {n} {k}");
        }
    }
}

/// All honest people are at one provider, so its limit hands the other seats to the liars. `risk` doesn't know that, and `risk_of` does.
#[test]
fn the_limit_can_favour_liars() {
    for round in 0..200 {
        let all = (1..=300).map(|n| Stand { place: place(&seed(round), "steady", &n.to_string()), name: small(n), provider: small(if n <= 30 { n } else { 0 }) });
        let pool = in_order(all.collect());
        let sits = drawn(&pool, 31, 14).unwrap().sits;
        assert!(sits.iter().filter(|s| s.name.low <= 30).count() >= 14);
        let of = parts(&pool, &sits, 14, 0);
        assert_eq!(of, [Part { people: 270, seats: 6 }, Part { people: 30, seats: 25 }]);
        assert_eq!(risk_of(&of, 14, 30), ONE);
    }
    assert!(risk(31, 14, 300, 30) < ONE / 1_000_000);
}

/// Every order of seven people at a few providers, and every set of them as the bad ones. Of the orders that look alike, which is all that is known before sealing,
/// no more may end in a group that reads than `risk_of` says: for each group of the hour, and also when any one seat passes on.
#[test]
fn no_pool_is_worse_than_the_figure() {
    let mut above_risk = 0;
    for providers in [[1, 1, 1, 1, 2, 3, 4], [1, 1, 1, 2, 2, 3, 3], [1, 1, 1, 1, 2, 2, 2], [1, 1, 1, 2, 2, 2, 3]] {
        for (n, k) in [(2, 3), (3, 3), (4, 3), (4, 5), (5, 5)] {
            // For what is seen of an order, and the group: how many orders, and for each set of bad ones how many read, without and with a seat that passed on
            let mut seen: HashMap<(Vec<u128>, usize), ([Vec<Part>; 2], u128, [Vec<u128>; 2])> = HashMap::new();
            orders((0..7).collect(), vec![], &mut |order| {
                let pool: Vec<_> = order.iter().enumerate().map(|(i, &who)| Stand { place: small(i), name: small(who), provider: small(providers[who]) }).collect();
                let looks: Vec<u128> = pool.iter().map(|s| if pool.iter().filter(|o| o.provider == s.provider).count() > of_one_provider(k) { s.provider.low } else { 0 }).collect();
                let hour = groups(pool.clone(), n, k, 2);
                for (g, sits) in hour.groups.iter().enumerate() {
                    let of = seen.entry((looks.clone(), g)).or_insert_with(|| ([parts(&pool, sits, k, 0), parts(&pool, sits, k, 1)], 0, [vec![0; 128], vec![0; 128]]));
                    assert_eq!(of.0[0], parts(&pool, sits, k, 0));
                    of.1 += 1;
                    let set = |who: &[Stand]| who.iter().fold(0usize, |t, s| t | 1 << s.name.low);
                    let held = set(sits);
                    // Who held a seat at any time, for each seat that somebody may give up
                    let later: Vec<usize> = (0..n).map(|i| {
                        let mut left = sits.clone();
                        let gone = left.remove(i).name;
                        held | next_seat(&hour.rest, &left, &[gone], k).map_or(0, |at| set(&hour.rest[at..=at]))
                    }).collect();
                    for bad in 0..128usize {
                        let reads = |held: usize| (held & bad).count_ones() as usize >= k;
                        if reads(held) { of.2[0][bad] += 1 }
                        if reads(held) || later.iter().any(|h| reads(*h)) { of.2[1][bad] += 1 }
                    }
                }
            });
            for (of, all, read) in seen.values() {
                for i in 0..2 {
                    let says: Vec<u128> = (0..=7).map(|bad| risk_of(&of[i], k, bad)).collect();
                    for bad in 0..128usize {
                        let many = bad.count_ones() as usize;
                        assert!(read[i][bad] * ONE <= says[many] * all, "{providers:?} {n} {k} {:?} {bad:b}", of[i]);
                        if i == 0 && read[i][bad] * ONE > risk(n, k, 7, many) * all { above_risk += 1 }
                    }
                }
            }
        }
    }
    assert!(above_risk > 100, "the limit made no difference: {above_risk}");
}

#[test]
fn the_parts_are_the_larger_providers_and_everybody_else() {
    let mut dice = Dice(13);
    let mut several = 0;
    for round in 0..300 {
        let (people, providers, replaced) = (20 + dice.next(100), 5 + dice.next(20), dice.next(4));
        let pool = in_order(pool(&mut dice, round, people, providers));
        let Some(d) = drawn(&pool, 7, 5) else { continue };
        let mut at: BTreeMap<u128, (usize, usize)> = BTreeMap::new();
        for s in &pool { at.entry(s.provider.low).or_default().0 += 1 }
        for s in &d.sits { at.get_mut(&s.provider.low).unwrap().1 += 1 }
        let (large, small): (Vec<_>, Vec<_>) = at.into_values().partition(|(people, _)| *people > 2);
        let more = |(people, seats): (usize, usize)| Part { people, seats: people.min(seats + replaced) };
        let mut want: Vec<Part> = large.into_iter().map(more).filter(|p| p.seats > 0).collect();
        let mut says = parts(&pool, &d.sits, 5, replaced);
        assert_eq!(says.pop(), Some(more(small.iter().fold((0, 0), |t, p| (t.0 + p.0, t.1 + p.1)))));
        several += usize::from(says.len() > 1);
        let key = |p: &Part| (p.people, p.seats);
        want.sort_by_key(key);
        says.sort_by_key(key);
        assert_eq!(says, want);
    }
    assert!(several > 100, "{several}");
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
fn the_figure_of_one_part_is_the_risk() {
    for (n, k, people) in [(31, 14, 1_000), (5, 3, 9), (21, 11, 50_000)] {
        for bad in [0, 1, 5, 9] { assert_eq!(risk_of(&[Part { people, seats: n }], k, people / 10 * bad), risk(n, k, people, people / 10 * bad)) }
        // More bad ones than people are all of them
        assert_eq!(risk_of(&[Part { people, seats: n }], k, usize::MAX), ONE);
    }
    // What can't be reckoned is one
    let p = |people, seats| Part { people, seats };
    for of in [vec![], vec![p(4, 5)], vec![p(9, 2), p(4, 5)], vec![p(4, 5), p(9, 2)], vec![p(9, 2), p(PEOPLE + 1, 2)], vec![p(9, 2), p(9_999, 1_025)], vec![p(9, 1); 1_025]] {
        assert_eq!(risk_of(&of, 3, 1), ONE);
    }
    assert_eq!(risk_of(&[p(9, 2), p(9, 2)], 1_025, 1), ONE);
}

/// Two parts with two seats each, and all four are needed: against every spread of the bad ones, also where they are reckoned with in heaps.
#[test]
fn the_figure_is_the_highest_over_all_spreads() {
    let worst = |bad: u128| (0..=bad.min(90)).map(|x| ways(x, 2) * ways((bad - x).min(80), 2)).max().unwrap();
    let all = ways(90, 2) * ways(80, 2);
    for bad in 0..=170u128 {
        let says = risk_of(&[Part { people: 90, seats: 2 }, Part { people: 80, seats: 2 }], 4, bad as usize);
        let heap = bad / 64 + 1;
        let most = if heap == 1 { bad } else { bad + 2 * heap };
        assert!(says * all >= worst(bad) * ONE && says * all <= worst(most.min(170)) * ONE + 4 * all, "{bad}");
    }
}

#[test]
fn tries_add_up() {
    let (once, next) = (risk(31, 14, 1_000, 50), risk(31, 14, 900, 50));
    assert_eq!(adds(0, once), once);
    assert_eq!(adds(once, next), once + next);
    for (a, b) in [(ONE, 0), (0, ONE), (ONE - 1, 1), (u128::MAX, u128::MAX), (ONE / 2, ONE / 2 + 1)] { assert_eq!(adds(a, b), ONE) }
    assert_eq!(adds(ONE - 2, 1), ONE - 1);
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
/// §6.2's second table: 1,000 enrolled, 90% of the honest awake, and a share of all who are awake at one provider, which has the 6 seats that it may have.
#[test]
fn the_large_providers_of_6_2() {
    let table: Vec<_> = rows("PRIVATE_COMPUTE_PHASE2-4.md", "### 6.2").into_iter().filter(|r| r[0].ends_with("% at one")).collect();
    assert_eq!(table.len(), 4);
    for row in table {
        let share: usize = row[0].trim_end_matches("% at one").parse().unwrap();
        for (i, percent) in [(1, 5), (2, 10), (3, 20)] {
            let bad = part(1_000, percent) as usize;
            let awake = bad + (1_000 - bad) * 90 / 100;
            let there = awake * share / 100;
            let of = if share == 0 { vec![Part { people: awake, seats: 31 }] } else { vec![Part { people: there, seats: 6 }, Part { people: awake - there, seats: 25 }] };
            is(&row[i], chance(risk_of(&of, 14, bad)));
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
