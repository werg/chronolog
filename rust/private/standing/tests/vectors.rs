//! The same vectors as `@chronolog/derivations/standing` checks. Each line: what is asked, what it is given, `=`, and what comes of it; `-` is none.
use standing::{changed, due, leaf_text, may_act, turn, Every, Leaf, OnChange, Slots, LEAF_TAG};

const VECTORS: &str = include_str!("../../../../packages/derivations/src/standing/standing.vectors.txt");

fn number(text: &str) -> u64 { text.parse().unwrap() }
fn bytes(hex: &str) -> Vec<u8> { (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect() }
fn hash(hex: &str) -> [u8; 32] { bytes(hex).try_into().unwrap() }
fn said(n: Option<u64>) -> String { n.map_or("-".into(), |n| n.to_string()) }

#[test]
fn says_what_the_vectors_say() {
    let mut seen = [0; 5];
    for line in VECTORS.lines().filter(|line| !line.is_empty() && !line.starts_with('#')) {
        let (given, wants) = line.split_once(" = ").unwrap();
        let mut words = given.split(' ');
        let what = words.next().unwrap();
        let g: Vec<&str> = words.collect();
        let n = |i: usize| number(g[i]);
        let (kind, got) = match what {
            "due" => (0, said(due(&Every { first_ms: n(0), every_ms: n(1), until_ms: n(2) }, n(3)))),
            // The changes one after the other: the times that make a slot, in order
            "changed" => {
                let w = OnChange { at_most: n(0), per_ms: n(1), until_ms: n(2) };
                let (mut s, mut made) = (Slots { next: 0, last_ms: n(3), here: 0 }, Vec::new());
                for at in g[4].split(',').map(number) {
                    if let Some(next) = changed(&w, &s, at) {
                        assert_eq!(next.next, s.next + 1);
                        made.push(at.to_string());
                        s = next
                    }
                }
                (1, if made.is_empty() { "-".into() } else { made.join(",") })
            }
            "turn" => (2, said(turn(n(0), n(1), n(2), n(3)))),
            "may_act" => (3, may_act(n(0), n(1), n(2), g[3] == "true").to_string()),
            "leaf" => {
                let l = Leaf { salt: hash(g[0]), task: hash(g[1]), n: n(2), fresh: hash(g[3]), result: hash(g[4]), units: n(5), output: hash(g[6]), act: hash(g[7]) };
                // The text here. That the leaf is its SHA-256 is checked in TypeScript
                (4, leaf_text(&l).iter().map(|b| format!("{b:02x}")).collect())
            }
            _ => panic!("{what}"),
        };
        assert_eq!(got, wants.split(' ').next().unwrap(), "{line}");
        seen[kind] += 1;
    }
    assert!(seen.iter().all(|&n| n > 0), "{seen:?}");
}

#[test]
fn the_tag_is_the_documents() {
    assert_eq!(&LEAF_TAG, b"chronolog-task-leaf/v1\0");
}
