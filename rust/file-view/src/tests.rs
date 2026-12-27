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
    assert!(view.writable("/mnt/w/x") && !view.writable("/mnt/a/x"));
    // What a mount covers has no name, though what is around it has one
    assert!(!view.writable("/mnt/w/keep/x"));
    let covered = View::whole().next(&[bind("/", "/", false), private("/mnt/a", 2)]).unwrap();
    assert_eq!((covered.name_of("/mnt/a/x", "/mnt/a/x"), covered.writable("/mnt/a/x")), (None, false));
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
    for text in ["", "\0", "M\0", "W\0\0", "M/a\0W\0\0", "M\0W\0/mnt/../x\0", "M\0W\0tmpfs0\0", "M\0W\0x\0", "M\0W\0", "M\0W/a\0/a\0", "M\0Q\0\0", "M\0W\0\0W\0\0", "M\0W/b\0\0W\0\0", "é\0"] {
        assert_eq!(View::read(text), None, "{text:?}");
    }
}

#[test]
fn a_view_has_a_bound() {
    let wants: Vec<Want> = (0..=MAX_ROWS).map(|n| private(if n == 0 { "/" } else { "/a" }, n as u32 + 1)).collect();
    assert_eq!(View::whole().next(&wants), Err(Refused::Full));
    assert!(View::whole().next(&wants[..MAX_ROWS]).is_ok());
}
