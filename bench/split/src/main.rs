//! `split-bench [table]`: what each gate costs, side by side, for 3 named, 3, 27 and 31 drawn seats.
//! `split-bench delay MS [T ...]`: each seat in a thread of its own, and each message on its way for so long.
//! `split-bench file PATH [T ...]`: a circuit of `secret-compiler mixed`, with made-up inputs, against its plain evaluation.
use chronolog_engine::seat::Run;
use chronolog_engine::{cost, Circuit, Seat, Shares, Step};
use split_bench::common::Made;
use split_bench::{circuit, dealt, group, Dealt, Table, WORK};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

const COUNT: u32 = 256;
/// As `t`. 0 is three named seats.
const GROUPS: [u8; 4] = [0, 1, 13, 15];

fn name(t: u8) -> String {
    if t == 0 {
        "3 named".into()
    } else {
        format!("{} drawn", 2 * u32::from(t) + 1)
    }
}

fn row(label: &str, circuit: &Circuit, inputs: &[u64], t: u8, each: f64) {
    let (who, _) = group(t).expect("a group");
    let c = cost(circuit, &who).expect("a circuit");
    let mut table = Table::new(circuit.clone(), inputs, t).expect("a table");
    let n = who.len() as f64;
    let (mut ahead, mut rounds, start) = (Duration::ZERO, 0, Instant::now());
    while table.round() {
        rounds += 1;
        if rounds == c.ahead_rounds {
            ahead = start.elapsed();
        }
    }
    let all = start.elapsed();
    assert!(table.right() && rounds == c.rounds, "{label}, {}: wrong", name(t));
    let ms = |d: Duration| d.as_secs_f64() * 1000.0 / n;
    println!(
        "{label:<9} {:<9} {:>9.1} {:>9.1} {:>5} {:>5} {:>10.3} {:>10.3}",
        name(t),
        c.ahead_bytes as f64 / each,
        (c.bytes - c.ahead_bytes) as f64 / each,
        c.ahead_rounds,
        c.rounds - c.ahead_rounds,
        ms(ahead),
        ms(all - ahead)
    );
}
fn head(what: &str) {
    println!(
        "{what}\n{:<9} {:<9} {:>19} {:>11} {:>21}\n{:<9} {:<9} {:>9} {:>9} {:>5} {:>5} {:>10} {:>10}",
        "", "", "B a seat sends", "rounds", "ms of a seat's core", "gate", "seats", "ahead", "then", "ahead", "then", "ahead", "then"
    );
}

type Sent = (usize, Instant, Vec<u8>);
/// One seat, until it is done: how long its run took, and how long of that it reckoned.
fn sit<P>(mut seat: Seat<P>, me: usize, to: &[Sender<Sent>], from: &Receiver<Sent>, delay: Duration) -> (Duration, Duration) {
    let (start, mut busy, mut inbox) = (Instant::now(), Duration::ZERO, vec![Vec::new(); to.len()]);
    // A seat may already send for the next round while another's message of this one is on its way
    let mut early: Vec<Sent> = Vec::new();
    loop {
        let at = Instant::now();
        let step = seat.step(std::mem::replace(&mut inbox, vec![Vec::new(); to.len()]));
        busy += at.elapsed();
        match step {
            Step::Send(out) => {
                out.into_iter().enumerate().filter(|(j, _)| *j != me).for_each(|(j, m)| to[j].send((me, Instant::now() + delay, m)).expect("the other seat is there"))
            }
            Step::Done(_) => return (start.elapsed(), busy),
            Step::Stopped(why) => panic!("seat {me} stopped: {why:?}"),
        }
        let mut got = vec![false; to.len()];
        got[me] = true;
        let mut latest = Instant::now();
        let mut waiting = std::mem::take(&mut early);
        while got.contains(&false) {
            let (j, when, m) = if waiting.is_empty() { from.recv().expect("the other seats are there") } else { waiting.remove(0) };
            if got[j] {
                early.push((j, when, m));
                continue;
            }
            got[j] = true;
            latest = latest.max(when);
            inbox[j] = m;
        }
        early.extend(waiting);
        std::thread::sleep(latest.saturating_duration_since(Instant::now()));
    }
}
/// The longest run of all seats, and the most that one reckoned.
fn delayed(circuit: &Circuit, inputs: &[u64], t: u8, delay: Duration) -> (Duration, Duration) {
    let (who, _) = group(t).expect("a group");
    let (to, from): (Vec<_>, Vec<_>) = (0..who.len()).map(|_| channel()).unzip();
    let circuit = Arc::new(circuit.clone());
    let context = Made(3).key();
    fn each<P: Send + 'static>(
        shares: Vec<Shares<P>>,
        to: Vec<Sender<Sent>>,
        from: Vec<Receiver<Sent>>,
        delay: Duration,
        make: impl Fn(usize, Shares<P>) -> Seat<P> + Send + Clone + 'static,
    ) -> (Duration, Duration) {
        let threads: Vec<_> = shares
            .into_iter()
            .zip(from)
            .enumerate()
            .map(|(me, (shares, from))| {
                let (to, make) = (to.clone(), make.clone());
                // The receivers stay until all are done
                std::thread::spawn(move || (sit(make(me, shares), me, &to, &from, delay), from))
            })
            .collect();
        let ends: Vec<_> = threads.into_iter().map(|t| t.join().expect("a seat's thread")).collect();
        ends.iter().fold((Duration::ZERO, Duration::ZERO), |(a, b), ((x, y), _)| (a.max(*x), b.max(*y)))
    }
    let seed = |me: usize| Made(100 + me as u64).key();
    match dealt(&circuit, inputs, t).expect("a dealing") {
        Dealt::Three(shares) => {
            each(shares, to, from, delay, move |place, s| Seat::three(&Run { circuit: &circuit, place, context, seed: seed(place) }, s).expect("a seat"))
        }
        Dealt::Drawn(shares) => {
            each(shares, to, from, delay, move |place, s| Seat::drawn(&Run { circuit: &circuit, place, context, seed: seed(place) }, &who, s).expect("a seat"))
        }
    }
}

fn groups(args: &[String]) -> Vec<u8> {
    if args.is_empty() {
        GROUPS.to_vec()
    } else {
        args.iter().map(|a| a.parse().expect("t, from 0 to 15")).collect()
    }
}
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("table") => {
            head(&format!(
                "{COUNT} of a gate side by side, all seats one after the other on one core. Bytes are for one gate, its share of the check in them, ms for all {COUNT}"
            ));
            for work in WORK {
                let (c, inputs) = circuit(work, COUNT).expect("a gate");
                GROUPS.iter().for_each(|t| row(work, &c, &inputs, *t, f64::from(COUNT)));
            }
        }
        Some("delay") => {
            let delay = Duration::from_millis(args.get(1).expect("how many ms").parse().expect("how many ms"));
            println!(
                "{COUNT} of a gate side by side, a thread for each seat, {} ms for each message\n{:<9} {:<9} {:>6} {:>9} {:>12}",
                delay.as_millis(),
                "gate",
                "seats",
                "rounds",
                "s in all",
                "s reckoning"
            );
            for work in ["mul64", "split64", "split32"] {
                let (c, inputs) = circuit(work, COUNT).expect("a gate");
                for t in groups(&args[2..]) {
                    let rounds = cost(&c, &group(t).expect("a group").0).expect("a circuit").rounds;
                    let (all, busy) = delayed(&c, &inputs, t, delay);
                    println!("{work:<9} {:<9} {rounds:>6} {:>9.2} {:>12.2}", name(t), all.as_secs_f64(), busy.as_secs_f64());
                }
            }
        }
        Some("file") => {
            let path = args.get(1).expect("a file of secret-compiler mixed");
            let circuit = Circuit::read(&std::fs::read(path).expect("the file")).expect("a circuit");
            let mut made = Made(4);
            let inputs: Vec<u64> = circuit.inputs.iter().map(|w| made.next() >> (64 - w)).collect();
            head(&format!("{path}: {} gates", circuit.gates.len()));
            groups(&args[2..]).iter().for_each(|t| row("all", &circuit, &inputs, *t, 1.0));
        }
        Some(other) => panic!("split-bench: no {other}"),
    }
}
