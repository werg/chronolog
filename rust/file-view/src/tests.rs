use super::*;

fn place(path: &str) -> At {
    At::Place { path: path.to_string(), read_only: false }
}
fn read_only(path: &str) -> At {
    At::Place { path: path.to_string(), read_only: true }
}
fn bind(at: &str, from: &str, read_only: bool) -> Want {
    Want::Bind { at: at.to_string(), from: from.to_string(), read_only }
}
fn keep(mount: usize, at: &str) -> Want {
    Want::Keep { mount, at: at.to_string(), read_only: false }
}
fn private(at: &str, n: u32) -> Want {
    Want::Private { at: at.to_string(), place: format!("tmpfs{n}") }
}
fn sandbox() -> View {
    View::whole().next(&[private("/", 1), bind("/in", "/mnt/a", true), bind("/w", "/mnt/w", false), bind("/w/keep", "/mnt/w/keep", true)]).unwrap()
}

#[test]
fn a_whole_view_leaves_every_path_as_it_is() {
    for path in ["/", "/mnt", "/mnt/a/b", "/dev/null"] {
        assert_eq!(View::whole().at(path), place(path));
    }
}

#[test]
fn mounts_are_listed_in_their_order_with_what_came_along() {
    let view = sandbox().next(&[keep(0, "/"), keep(2, "/w"), bind("/all", "/w", false)]).unwrap();
    let listed: Vec<_> = view.mounts().map(|(name, place, read_only)| format!("{name} {place} {}", if read_only { "r" } else { "w" })).collect();
    assert_eq!(listed, ["/ tmpfs1 w", "/w /mnt/w w", "/all /mnt/w w", "/all/keep /mnt/w/keep r"]);
    assert_eq!(View::whole().mounts().collect::<Vec<_>>(), [("/".to_string(), "/", false)]);
}

#[test]
fn a_name_leads_to_the_place_of_the_nearest_mount() {
    let view = sandbox();
    assert_eq!(view.at("/"), place("tmpfs1"));
    assert_eq!(view.at("/mnt/secret"), place("tmpfs1/mnt/secret"));
    assert_eq!(view.at("/in"), read_only("/mnt/a"));
    assert_eq!(view.at("/in/x/y"), read_only("/mnt/a/x/y"));
    // A name that only begins alike is another
    assert_eq!(view.at("/input"), place("tmpfs1/input"));
    assert_eq!(view.at("/w/keep/x"), read_only("/mnt/w/keep/x"));
    assert_eq!(view.mounted("/w"), (true, true));
    assert_eq!(view.mounted("/w/keep"), (true, false));
    assert_eq!(view.mounted("/w/kee"), (false, false));
    assert_eq!(view.listed("/").collect::<Vec<_>>(), [("in", "/mnt/a"), ("w", "/mnt/w")]);
}

#[test]
fn a_place_has_a_name_only_where_it_is_seen() {
    let view = sandbox();
    assert_eq!(view.name_of("/mnt/a/x", "/mnt/a/x").as_deref(), Some("/in/x"));
    assert_eq!(view.name_of("/mnt/secret", "/mnt/secret"), None);
    assert_eq!(view.name_of("/mnt", "/"), None);
    // What a mount covers has no name, though what is around it has one
    let covered = View::whole().next(&[bind("/", "/", false), private("/mnt/a", 2)]).unwrap();
    assert_eq!(covered.name_of("/mnt/a/x", "/mnt/a/x"), None);
    assert_eq!(covered.name_of("/mnt/ab", "/nowhere").as_deref(), Some("/mnt/ab"));
}

#[test]
fn the_next_table_has_nothing_that_this_one_has_not() {
    let view = sandbox();
    let inner = view.next(&[bind("/", "/", false), bind("/again", "/w", false), bind("/rw", "/in", false)]).unwrap();
    assert_eq!(inner.at("/rw/x"), read_only("/mnt/a/x"));
    // With all that is mounted below it
    assert_eq!(inner.at("/again/keep/x"), read_only("/mnt/w/keep/x"));
    assert_eq!(inner.at("/again/y"), place("/mnt/w/y"));
    // A name of the drive is one like any other
    assert_eq!(inner.next(&[bind("/", "/mnt/secret", false)]).unwrap().at("/"), place("tmpfs1/mnt/secret"));
    let scoped = View::scoped(["/mnt/a"].into_iter());
    assert_eq!((scoped.at("/mnt/a/x"), scoped.at("/mnt/ab"), scoped.at("/")), (place("/mnt/a/x"), At::Closed, At::Closed));
    let part = scoped.next(&[bind("/", "/mnt", false)]).unwrap();
    assert_eq!((part.at("/a/x"), part.at("/b")), (place("/mnt/a/x"), At::Closed));
}

#[test]
fn what_a_process_was_given_hides_nothing_it_can_uncover() {
    let mine = View::whole().next(&[bind("/", "/", false), private("/mnt/home", 1)]).unwrap();
    // Its own mount it can take away
    assert_eq!(mine.next(&[keep(0, "/")]).unwrap().at("/mnt/home/x"), place("/mnt/home/x"));
    let given = mine.own();
    for wants in [&[keep(0, "/")][..], &[bind("/", "/", false)], &[keep(0, "/old"), bind("/", "/mnt", false)]] {
        let view = given.next(wants).unwrap();
        assert_eq!(view.name_of("/mnt/home/x", "/mnt/home/x"), None);
    }
    assert_eq!(given.next(&[keep(1, "/")]), Err(Refused::Invalid));
    assert_eq!(given.next(&[keep(0, "/"), keep(0, "/b")]), Err(Refused::Invalid));
    assert_eq!(given.next(&[]), Err(Refused::Invalid));
    assert_eq!(given.next(&[keep(0, "/"), bind("/a/../b", "/", false)]), Err(Refused::Invalid));
    assert_eq!(given.next(&[bind("/", "/a/..", false)]), Err(Refused::Invalid));
}

#[test]
fn a_new_root_takes_the_place_of_the_old_one() {
    // What bwrap does: a file system at /tmp, that as the root and the old one below it, what is wanted from there, and the old one goes
    let start = View::whole().own();
    let made = start.next(&[keep(0, "/"), private("/tmp", 1)]).unwrap();
    let turned = made.next(&[keep(1, "/"), keep(0, "/oldroot")]).unwrap();
    // The new root was mounted at /tmp and went from there: the /tmp of before shows
    assert_eq!(turned.at("/oldroot/tmp/x"), place("/tmp/x"));
    let bound = turned.next(&[keep(0, "/"), keep(1, "/oldroot"), bind("/newroot", "/oldroot", true)]).unwrap();
    let done = bound.next(&[keep(2, "/")]).unwrap();
    assert_eq!((done.at("/tmp/x"), done.at("/mnt/a"), done.at("/oldroot/mnt")), (read_only("/tmp/x"), read_only("/mnt/a"), read_only("/oldroot/mnt")));
}

#[test]
fn a_view_is_read_only_from_the_text_it_gives() {
    let view = sandbox().next(&[keep(0, "/"), keep(1, "/x")]).unwrap();
    assert_eq!(View::read(&view.text()), Some(view.clone()));
    assert_eq!(View::whole().text(), "M\0W\0\0");
    for text in ["", "\0", "M\0", "W\0\0", "M/a\0W\0\0", "M\0W\0/mnt/../x\0", "M\0W\0tmpfs0\0", "M\0W\0x\0", "M\0W\0", "M\0W/a\0/a\0", "M\0Q\0\0", "M\0W\0\0W\0\0", "M\0W/b\0\0W\0\0", "é\0", "M\0M\0W\0\0", "M\0W\0\0M\0", "M\0W\0\0W/a-b\0\0W/a/b\0\0"] {
        assert_eq!(View::read(text), None, "{text:?}");
    }
}

#[test]
fn a_path_below_a_root_has_a_name_after_each_slash() {
    for path in ["", "/a", "/a/b", "/...", "/.a/a.", "/é"] {
        assert!(is_below(path), "{path:?}");
    }
    for path in ["/", "a", "//a", "/a/", "/a//b", "/.", "/..", "/./a", "/a/../b", "/a/..", "/a\0b", "/\0"] {
        assert!(!is_below(path), "{path:?}");
    }
}

#[test]
fn a_view_has_a_bound() {
    let wants: Vec<Want> = (0..=MAX_ROWS).map(|n| private(if n == 0 { "/" } else { "/a" }, n as u32 + 1)).collect();
    assert_eq!(View::whole().next(&wants), Err(Refused::Full));
    assert!(View::whole().next(&wants[..MAX_ROWS]).is_ok());
    let long = "/a".repeat(MAX_TEXT / 2);
    assert!(View::whole().next(&[keep(0, "/"), bind("/", &long, false)]).is_ok());
    assert_eq!(View::whole().next(&[keep(0, "/"), bind("/", &long, false), private("/b", 1)]), Err(Refused::Full));
    // What is no mount at all is said first
    assert_eq!(View::whole().next(&[wants, vec![keep(1, "/")]].concat()), Err(Refused::Invalid));
}

#[test]
fn rows_are_in_an_order_where_what_is_below_a_name_comes_right_after_it() {
    let view = View::whole().next(&[private("/", 1), private("/a.b", 2), private("/a-b", 3), private("/a", 4), private("/a/z", 5), private("/ab", 6)]).unwrap().own();
    assert_eq!(view.text(), "M\0W\0tmpfs1\0W/a\0tmpfs4\0W/a/z\0tmpfs5\0W/a-b\0tmpfs3\0W/a.b\0tmpfs2\0W/ab\0tmpfs6\0");
}

/// The rules as plainly as they can be said, however slow: a table goes through all of its rows for everything.
mod plain {
    use super::super::{after, inside, is_below, is_private_root, outside, At, Refused, Want, MAX_ROWS, MAX_TEXT};
    use std::collections::BTreeMap;

    /// Names as lists of their parts: these are in the order of the rows.
    pub type Name = Vec<String>;
    pub type Rows = BTreeMap<Name, (Option<String>, bool)>;
    #[derive(Clone, Debug)]
    pub struct Table {
        pub mounts: Vec<(String, Rows)>,
        pub seen: Rows,
    }
    pub fn parts(name: &str) -> Name {
        name.split('/').map(str::to_owned).collect()
    }

    impl Table {
        pub fn of(mounts: Vec<(String, Rows)>) -> Result<Table, Refused> {
            let mut seen = Rows::new();
            let (mut count, mut size) = (0, 0);
            for (at, rows) in &mounts {
                seen.retain(|name, _| after(&name.join("/"), at).is_none());
                for (under, row) in rows {
                    let name = [at.as_str(), &under.join("/")].concat();
                    count += 1;
                    size += name.len() + row.0.as_ref().map_or(0, String::len);
                    seen.insert(parts(&name), row.clone());
                }
            }
            if count > MAX_ROWS || size > MAX_TEXT {
                return Err(Refused::Full);
            }
            if seen.contains_key(&parts("")) { Ok(Table { mounts, seen }) } else { Err(Refused::Invalid) }
        }
        pub fn own(&self) -> Table {
            Table { mounts: vec![(String::new(), self.seen.clone())], seen: self.seen.clone() }
        }
        /// The place that `name` leads to, and the name of the row that says so.
        pub fn at(&self, name: &str) -> (At, String) {
            let name = inside(name);
            let (row, (place, read_only)) = self.seen.iter().filter(|(row, _)| after(name, &row.join("/")).is_some()).max_by_key(|(row, _)| row.len()).unwrap();
            let row = row.join("/");
            (place.as_ref().map_or(At::Closed, |place| At::Place { path: outside([place, &name[row.len()..]].concat()), read_only: *read_only }), row)
        }
        /// The names of `place`, in the order of the rows that say so.
        pub fn names(&self, place: &str) -> Vec<String> {
            self.seen.iter().filter_map(|(row, (above, _))| {
                let row = row.join("/");
                let name = outside([&row, after(inside(place), above.as_deref()?)?].concat());
                let (leads, by) = self.at(&name);
                (by == row && matches!(leads, At::Place { path, .. } if path == place)).then_some(name)
            }).collect()
        }
        pub fn mounted(&self, name: &str) -> (bool, bool) {
            let below = |row: &Name| after(&row.join("/"), inside(name)).is_some_and(|rest| !rest.is_empty());
            (self.seen.contains_key(&parts(inside(name))), self.seen.keys().any(below))
        }
        pub fn listed(&self, name: &str) -> Vec<(String, String)> {
            self.seen.iter().filter_map(|(row, (place, _))| {
                let (last, folder) = row.split_last()?;
                (!folder.is_empty() && folder == parts(inside(name))).then_some((last.clone(), outside(place.clone()?)))
            }).collect()
        }
        fn part(&self, name: &str) -> Rows {
            let name = inside(name);
            let first = match self.at(name).0 {
                At::Closed => (None, self.seen[&parts(&self.at(name).1)].1),
                At::Place { path, read_only } => (Some(inside(&path).to_owned()), read_only),
            };
            let below = self.seen.iter().filter_map(|(row, what)| Some((parts(after(&row.join("/"), name)?), what.clone())));
            below.chain([(parts(""), first)]).collect()
        }
        pub fn next(&self, wants: &[Want]) -> Result<Table, Refused> {
            let mut kept = Vec::new();
            let mut mounts = Vec::new();
            for want in wants {
                let (at, mut rows, read_only) = match want {
                    Want::Keep { mount, at, read_only } if *mount < self.mounts.len() && !kept.contains(mount) => {
                        kept.push(*mount);
                        (at, self.mounts[*mount].1.clone(), *read_only)
                    }
                    Want::Bind { at, from, read_only } if is_below(inside(from)) => (at, self.part(from), *read_only),
                    Want::Private { at, place } if is_private_root(place) => (at, Rows::from([(parts(""), (Some(place.clone()), false))]), false),
                    _ => return Err(Refused::Invalid),
                };
                if !is_below(inside(at)) {
                    return Err(Refused::Invalid);
                }
                rows.values_mut().for_each(|row| row.1 = row.0.is_some() && (row.1 || read_only));
                mounts.push((inside(at).to_owned(), rows));
            }
            Table::of(mounts)
        }
        pub fn text(&self) -> String {
            self.mounts.iter().map(|(at, rows)| format!("M{at}\0") + &rows.iter().map(|(under, (place, read_only))| match place {
                None => format!("X{}\0", under.join("/")),
                Some(place) => format!("{}{}\0{place}\0", if *read_only { "R" } else { "W" }, under.join("/")),
            }).collect::<String>()).collect()
        }
    }
}

struct Random(u64);
impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % n
    }
    /// Names that are often alike, or begin so, with bytes on both sides of the slash.
    fn path(&mut self) -> String {
        let parts = self.below(5);
        let path: String = (0..parts).map(|_| ["/a", "/a", "/b", "/a-b", "/a.b", "/ab", "/aaaaaaaa", "/aaaaaaaab", "/é"][self.below(9)]).collect();
        outside(path)
    }
    fn want(&mut self, view: &View) -> Want {
        let (at, read_only) = (if self.below(4) == 0 { "/".to_owned() } else { self.path() }, self.below(3) == 0);
        match self.below(40) {
            0 => Want::Bind { at, from: "/a/../b".to_owned(), read_only },
            1 => Want::Private { at, place: "/a".to_owned() },
            2..=12 => Want::Keep { mount: self.below(view.mounts.len()), at, read_only },
            13..=20 => Want::Private { at, place: format!("tmpfs{}", 1 + self.below(5)) },
            _ => Want::Bind { at, from: self.path(), read_only },
        }
    }
}

fn same(view: &View, plain: &plain::Table, random: &mut Random) {
    assert_eq!(view.text(), plain.text());
    assert_eq!(View::read(&view.text()).as_ref(), Some(view));
    let seen: Vec<_> = view.seen.iter().map(|row| (plain::parts(&row.at), (row.place.clone(), row.read_only))).collect();
    assert_eq!(seen, plain.seen.clone().into_iter().collect::<Vec<_>>());
    for _ in 0..if view.seen.len() > 100 { 1 } else { 12 } {
        let name = random.path();
        assert_eq!(view.at(&name), plain.at(&name).0, "{name}");
        assert_eq!(view.mounted(&name), plain.mounted(&name), "{name}");
        let listed: Vec<_> = view.listed(&name).map(|(last, place)| (last.to_owned(), place.to_owned())).collect();
        assert_eq!(listed, plain.listed(&name), "{name}");
        // A place that some name has, or one that perhaps none has
        let place = match view.at(&random.path()) {
            At::Place { path, .. } => path,
            At::Closed => random.path(),
        };
        let (names, hint) = (plain.names(&place), random.path());
        let hinted = names.iter().find(|name| **name == hint).or(names.first());
        assert_eq!(view.name_of(&place, &hint).as_ref(), hinted, "{place} {hint}");
    }
}

#[test]
fn random_tables_are_what_the_plain_rules_say() {
    let (mut made, mut full, mut invalid, mut most) = (0, 0, 0, 0);
    for seed in 1..=400 {
        println!("seed {seed}");
        let mut random = Random(0x9e37_79b9_7f4a_7c15_u64.wrapping_mul(seed));
        let scope: Vec<String> = (0..random.below(6)).map(|_| random.path()).map(|path| inside(&path).to_owned()).collect();
        let mut view = if seed % 3 == 0 { View::scoped(scope.iter().map(String::as_str)) } else { View::whole() };
        let mut rows = plain::Rows::from([(plain::parts(""), (if seed % 3 == 0 { None } else { Some(String::new()) }, false))]);
        if seed % 3 == 0 {
            rows.extend(scope.iter().map(|path| (plain::parts(path), (Some(path.clone()), false))));
        }
        let mut plain = plain::Table::of(vec![(String::new(), rows)]).unwrap();
        same(&view, &plain, &mut random);
        for _ in 0..12 {
            let mut wants: Vec<Want> = (0..random.below(8)).map(|_| random.want(&view)).collect();
            if random.below(4) != 0 {
                wants.insert(0, if random.below(2) == 0 { bind("/", "/", false) } else { keep(0, "/") });
            }
            // Some tables take in all of themselves again and again
            if seed % 50 == 0 {
                wants = vec![keep(0, "/"), bind(&random.path(), "/", false), bind(&random.path(), "/", true), bind(&random.path(), "/", false)];
            }
            match (view.next(&wants), plain.next(&wants)) {
                (Ok(next), Ok(other)) => {
                    (view, plain) = if random.below(4) == 0 { (next.own(), other.own()) } else { (next, other) };
                    same(&view, &plain, &mut random);
                    (made, most) = (made + 1, most.max(view.seen.len()));
                }
                (next, other) => {
                    let refused = next.expect_err("the plain table refuses it");
                    assert_eq!(Some(refused), other.err());
                    *(if refused == Refused::Full { &mut full } else { &mut invalid }) += 1;
                }
            }
        }
    }
    // It has seen every kind
    assert!(made > 1000 && full > 2 && invalid > 100 && most > 100, "{made} made, {full} full, {invalid} invalid, {most} rows at most");
}

#[test]
fn a_text_that_is_not_quite_one_is_none() {
    let mut random = Random(7);
    let view = sandbox().next(&[keep(0, "/"), keep(1, "/x"), bind("/x/a-b", "/w", false), bind("/x/a", "/w", true)]).unwrap();
    let text = view.text();
    let (mut read, all) = (0, 20_000);
    for _ in 0..all {
        let mut texts: Vec<&str> = text.split_terminator('\0').collect();
        let (from, to) = (random.below(texts.len()), random.below(texts.len()));
        match random.below(3) {
            0 => texts.swap(from, to),
            1 => texts[from] = texts[to],
            _ => _ = texts.remove(from),
        }
        let other: String = texts.iter().map(|text| format!("{text}\0")).collect();
        if let Some(view) = View::read(&other) {
            assert_eq!(view.text(), other);
            read += 1;
        }
    }
    assert!(read > 0 && read < all);
}
