//! Made-up cases with the answers of this crate, one in each line, for the second evaluator (specs/lean/draw/Draw.lean), which says what the words mean.
use chronolog_draw::{drawn, groups, in_order, next_seat, risk, risk_of_run, Key, Stand};

struct Dice(u64);
impl Dice {
    fn word(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
    fn next(&mut self, below: usize) -> usize { (self.word() >> 11) as usize % below }
    fn key(&mut self) -> Key {
        // Places that differ only in their lower half too
        let high = self.next(50) as u128;
        Key { high, low: ((self.word() as u128) << 64) | self.word() as u128 }
    }
}
fn small(n: usize) -> Key { Key { high: 0, low: n as u128 } }
fn whole(of: &[Stand]) -> String {
    of.iter().fold(of.len().to_string(), |t, s| format!("{t} {} {} {} {}", s.place.high, s.place.low, s.name.low, s.provider.low))
}
fn names<'a>(of: impl Iterator<Item = &'a Stand>) -> String { of.map(|s| format!(" {}", s.name.low)).collect() }

fn main() {
    let mut dice = Dice(2_027);
    for _ in 0..900 {
        let (people, providers) = (dice.next(90), 1 + dice.next(14));
        let pool: Vec<Stand> = (1..=people).map(|n| Stand { place: dice.key(), name: small(n), provider: { let which = dice.next(providers); small(which) } }).collect();
        let (n, k, many) = (1 + dice.next(16), dice.next(10), dice.next(5));
        let hour = groups(in_order(pool.clone()), n, k, many);
        println!("hour {n} {k} {many} {} {}{} {}{}", whole(&pool), hour.groups.len(), names(hour.groups.iter().flatten()), hour.rest.len(), names(hour.rest.iter()));
        if let Some(mut d) = drawn(&in_order(pool), n, k) {
            let at = dice.next(n);
            let gone = d.sits.remove(at).name;
            let which = dice.next(people);
            let barred = small(1 + which);
            let next = next_seat(&d.rest, &d.sits, &[gone, barred], k).map_or(0, |i| d.rest[i].name.low);
            println!("seat {k} {} 2 {} {} {} {next}", whole(&d.sits), gone.low, barred.low, whole(&d.rest));
        }
    }
    for _ in 0..600 {
        let top = if dice.next(2) == 0 { 60 } else { 20_000 };
        let awake = 1 + dice.next(top);
        let (bad, n) = (dice.next(awake + 2), dice.next(50));
        let k = dice.next(n + 2);
        println!("risk {n} {k} {awake} {bad} {}", risk(n, k, awake, bad));
        let (redos, replaced) = (dice.next(5), dice.next(9));
        println!("run {n} {k} {awake} {bad} {redos} {replaced} {}", risk_of_run(n, k, awake, bad, redos as u32, replaced));
    }
}
