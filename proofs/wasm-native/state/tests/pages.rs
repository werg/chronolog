//! Compared with the runtime (`bench/pausing/pages.ts` writes `pages.txt`), and what nobody may be told.
use sha2::{Digest as _, Sha256};
use state::{
    Broken, Children, Digest, HOLE, Nodes, PAGE, PAGE_AT, PAGE_END, PAGE_HEAD, PAGE_WORDS, Page,
    Pages, State, follow, page, put_page,
};
use std::collections::BTreeMap;

fn sha(parts: &[&[u8]]) -> Digest {
    let mut all = Sha256::new();
    parts.iter().for_each(|p| all.update(p));
    all.finalize().into()
}
fn hex(d: &Digest) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Default)]
struct Known {
    all: BTreeMap<Digest, Children>,
    asked: usize,
    /// Changes one child of the so-many-th node that is asked for.
    lie: Option<usize>,
}
impl Nodes for Known {
    fn children(&mut self, of: &Digest) -> Children {
        self.asked += 1;
        let mut out = self.all[of];
        if self.lie == Some(self.asked) {
            out[17][3] ^= 1;
        }
        out
    }
    fn made(&mut self, hash: &Digest, children: &Children) {
        self.all.insert(*hash, *children);
    }
}

const NOTHING: Pages = Pages {
    bytes: 0,
    root: HOLE,
};
fn filled(with: u8) -> Digest {
    page(sha, &[with; PAGE])
}

#[test]
fn names_every_memory_as_the_runtime_does() {
    let (mut known, mut now, mut has) = (Known::default(), NOTHING, BTreeMap::<u32, u8>::new());
    let (mut commits, mut grown_deeper, mut zeroed) = (0, 0, 0);
    for line in include_str!("pages.txt").lines() {
        if line == "new" {
            (now, has) = (NOTHING, BTreeMap::new());
            continue;
        }
        let words: Vec<_> = line.split(' ').collect();
        let [pages, written @ .., root] = &words[..] else {
            panic!("{line}")
        };
        let changes = written.iter().map(|w| {
            let (at, is) = w.split_once(':').expect("at:value");
            let (number, is): (u32, u8) = (at.parse().expect("page"), is.parse().expect("byte"));
            let was = has.insert(number, is).unwrap_or(0);
            zeroed += usize::from(was != 0 && is == 0);
            Page {
                number,
                was: filled(was),
                is: filled(is),
            }
        });
        let changes: Vec<_> = changes.collect();
        let bytes = pages.parse::<u64>().expect("pages") * PAGE as u64;
        let next = follow(sha, &now, bytes, &changes, &mut known).expect("a true change");
        assert_eq!(&hex(&next.name(sha).expect("a memory")), root, "{line}");
        grown_deeper += usize::from(now.root != HOLE && next.bytes > now.bytes);
        now = next;
        commits += 1;
    }
    assert!(
        commits >= 20 && grown_deeper >= 4 && zeroed >= 3,
        "{commits} {grown_deeper} {zeroed}"
    );
}

/// 5000 pages, of which every seventh has something.
fn some(known: &mut Known) -> Pages {
    let pages: Vec<_> = (0..5000)
        .step_by(7)
        .map(|number| Page {
            number,
            was: HOLE,
            is: filled(1 + (number % 5) as u8),
        })
        .collect();
    follow(sha, &NOTHING, 5000 * PAGE as u64, &pages, known).expect("a memory")
}

#[test]
fn takes_no_other_page_or_node_for_that_of_the_state() {
    let mut known = Known::default();
    let from = some(&mut known);
    let to = |pages: &[Page], known: &mut Known| follow(sha, &from, from.bytes, pages, known);
    let true_one = Page {
        number: 700,
        was: filled(1),
        is: filled(9),
    };
    let next = to(&[true_one], &mut known).expect("a true change");
    assert_ne!(next, from);
    // Another content than the state has, a page left out by calling it zero, and one of zeros that is called something
    for was in [filled(2), HOLE] {
        assert_eq!(
            to(&[Page { was, ..true_one }], &mut known),
            Err(Broken::Tree)
        );
    }
    assert_eq!(
        to(
            &[Page {
                number: 701,
                ..true_one
            }],
            &mut known
        ),
        Err(Broken::Tree)
    );
    // A lie about any node on the way
    known.asked = 0;
    to(&[true_one], &mut known).expect("a true change");
    let asked = known.asked;
    assert_eq!(asked, 3);
    for lie in 1..=asked {
        (known.asked, known.lie) = (0, Some(lie));
        assert_eq!(to(&[true_one], &mut known), Err(Broken::Tree));
    }
    known.lie = None;
    // Twice, in another order, or outside
    assert_eq!(to(&[true_one, true_one], &mut known), Err(Broken::Pages));
    let other = Page {
        number: 7,
        was: filled(3),
        is: HOLE,
    };
    assert!(to(&[other, true_one], &mut known).is_ok());
    assert_eq!(to(&[true_one, other], &mut known), Err(Broken::Pages));
    assert_eq!(
        to(
            &[Page {
                number: 5000,
                was: HOLE,
                is: filled(1)
            }],
            &mut known
        ),
        Err(Broken::Pages)
    );
}

#[test]
fn a_memory_only_grows_and_with_zeros() {
    let mut known = Known::default();
    let from = some(&mut known);
    assert_eq!(
        follow(sha, &from, from.bytes - PAGE as u64, &[], &mut known),
        Err(Broken::Length)
    );
    assert_eq!(
        follow(sha, &from, from.bytes + 1, &[], &mut known),
        Err(Broken::Length)
    );
    let more = from.bytes + 16 * PAGE as u64;
    let new = Page {
        number: 5001,
        was: HOLE,
        is: filled(1),
    };
    assert!(follow(sha, &from, more, &[new], &mut known).is_ok());
    // A tree can have something where its memory has ended. Nobody can say so and have it
    let ghost = Pages {
        bytes: from.bytes,
        root: follow(sha, &from, more, &[new], &mut known)
            .expect("a memory")
            .root,
    };
    let page = Page {
        was: filled(1),
        is: filled(2),
        ..new
    };
    assert_eq!(
        follow(sha, &ghost, more, &[page], &mut known),
        Err(Broken::Tree)
    );
    assert_eq!(
        follow(
            sha,
            &Pages {
                bytes: 0,
                root: from.root
            },
            more,
            &[],
            &mut known
        ),
        Err(Broken::Length)
    );
}

#[test]
fn every_part_of_a_state_is_in_its_name() {
    let state = State {
        salt: [1; 32],
        memory: [2; 32],
        frames: b"frames",
        globals: b"globals",
        slices: 3,
        fuel: 4,
        host: [5; 32],
    };
    let others = [
        State {
            salt: [0; 32],
            ..state
        },
        State {
            memory: [0; 32],
            ..state
        },
        State {
            frames: b"framesg",
            globals: b"lobals",
            ..state
        },
        State {
            globals: b"",
            ..state
        },
        State { slices: 4, ..state },
        State { fuel: 3, ..state },
        State {
            host: [0; 32],
            ..state
        },
        State {
            slices: 4,
            fuel: 3,
            ..state
        },
    ];
    let mut names: Vec<_> = others.iter().chain([&state]).map(|s| s.name(sha)).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), 9);
}

/// The message of a page, put together word by word, is the one that is hashed.
#[test]
fn a_page_lies_in_its_message_as_it_is_hashed() {
    for seed in 1..=3u32 {
        let bytes: [u8; PAGE] = std::array::from_fn(|i| {
            ((i as u32).wrapping_mul(seed.wrapping_mul(2654435761)) >> 24) as u8
        });
        let mut whole = [&PAGE_HEAD[..], &bytes, &PAGE_END, &[0x80]].concat();
        whole.resize(8 * (PAGE_AT + PAGE_WORDS), 0);
        let mut words = [u64::MAX; PAGE_WORDS];
        put_page(&mut words, &bytes);
        let put: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(put, whole[8 * PAGE_AT..]);
    }
}
