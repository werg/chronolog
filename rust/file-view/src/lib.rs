//! What a process sees of the files. A `View` is a table from names to places: a name is a path as the process says it, a place is where the host has
//! it. `..` and symbolic links are taken by the host, on names; only what comes out is a place. So nothing a process says names what its table does not.
//!
//! A place is a path of the job (`/mnt/a`, `/pkg/x`, `/dev/null`), or lies in a private file system of a view (`tmpfs1/a`), which no path names: paths
//! begin with a slash. The root is the empty text in here, for both.
//!
//! A new table is made of an old one (`next`, `own`) and has no place that the old one had not, nor one to write that the old one only read.
use std::collections::BTreeMap;

#[cfg(feature = "wasm")]
mod wasm;

/// The most rows of a view, and bytes of their names and places.
pub const MAX_ROWS: usize = 1024;
pub const MAX_TEXT: usize = 256 * 1024;

/// What is at a name and below it. No place: something is there, and it is closed to this process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub place: Option<String>,
    pub read_only: bool,
}

/// Something mounted: a part of an earlier table with all that was mounted in that part, by the name below `at`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Mount {
    at: String,
    rows: BTreeMap<String, Row>,
}

/// In their order: a later mount covers what is below its name of the earlier ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    mounts: Vec<Mount>,
    /// What comes of them, by name.
    seen: BTreeMap<String, Row>,
}

/// Where a name leads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum At {
    Closed,
    Place { path: String, read_only: bool },
}

/// A mount of the table that is to be.
#[derive(Clone, Debug)]
pub enum Want {
    /// The one with this number stays, at this name. It may become read-only.
    Keep { mount: usize, at: String, read_only: bool },
    /// What the table so far has at `from`, and below it.
    Bind { at: String, from: String, read_only: bool },
    /// A private file system, which the host has made at this place.
    Private { at: String, place: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Invalid,
    Full,
}

/// The place of a private file system.
fn is_private_root(place: &str) -> bool {
    place.strip_prefix("tmpfs").is_some_and(|n| !n.is_empty() && n.len() < 17 && !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit()))
}
/// A path below a root: nothing, or names with a slash before each.
fn is_below(path: &str) -> bool {
    path.is_empty() || path.strip_prefix('/').is_some_and(|p| p.split('/').all(|s| !matches!(s, "" | "." | "..") && !s.contains('\0')))
}
fn is_place(place: &str) -> bool {
    let root = place.find('/').unwrap_or(place.len());
    (root == 0 || is_private_root(&place[..root])) && is_below(&place[root..])
}
fn inside(name: &str) -> &str {
    if name == "/" { "" } else { name }
}
fn outside(path: String) -> String {
    if path.is_empty() { "/".to_owned() } else { path }
}
/// What `path` has after `above`, if it is that or below it.
fn after<'a>(path: &'a str, above: &str) -> Option<&'a str> {
    path.strip_prefix(above).filter(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl View {
    fn of(mounts: Vec<Mount>) -> Result<View, Refused> {
        let mut seen: BTreeMap<String, Row> = BTreeMap::new();
        let (mut count, mut size) = (0, 0);
        for Mount { at, rows } in &mounts {
            seen.retain(|name, _| after(name, at).is_none());
            count += rows.len();
            size += rows.iter().map(|(under, row)| at.len() + under.len() + row.place.as_ref().map_or(0, String::len)).sum::<usize>();
            if count > MAX_ROWS || size > MAX_TEXT {
                return Err(Refused::Full);
            }
            for (under, row) in rows {
                seen.insert([at, under.as_str()].concat(), row.clone());
            }
        }
        if !seen.contains_key("") {
            return Err(Refused::Invalid);
        }
        Ok(View { mounts, seen })
    }
    fn one(rows: BTreeMap<String, Row>) -> View {
        View { mounts: vec![Mount { at: String::new(), rows: rows.clone() }], seen: rows }
    }

    /// Every path as it is: what a process sees that has no view.
    pub fn whole() -> View {
        View::one(BTreeMap::from([(String::new(), Row { place: Some(String::new()), read_only: false })]))
    }
    /// Only what is at these paths and below them; the rest is closed.
    pub fn scoped<'a>(paths: impl Iterator<Item = &'a str>) -> View {
        let mut rows = BTreeMap::from([(String::new(), Row { place: None, read_only: false })]);
        for path in paths {
            rows.insert(path.to_owned(), Row { place: Some(path.to_owned()), read_only: false });
        }
        View::one(rows)
    }

    /// The row that says of `name`, and what the name has after it. The root has one.
    fn row<'a>(&self, name: &'a str) -> (&Row, &'a str) {
        let mut end = name.len();
        loop {
            if let Some(row) = self.seen.get(&name[..end]) {
                return (row, &name[end..]);
            }
            end = name[..end].rfind('/').unwrap_or(0);
        }
    }
    /// Where `name` leads, a path with neither `..` nor links in it.
    pub fn at(&self, name: &str) -> At {
        let (Row { place, read_only }, rest) = self.row(name);
        place.as_ref().map_or(At::Closed, |place| At::Place { path: outside([place, inside(rest)].concat()), read_only: *read_only })
    }
    /// The names at which `place` is seen, the first in order first.
    fn names<'a>(&'a self, place: &'a str) -> impl Iterator<Item = (String, bool)> + 'a {
        let place = inside(place);
        self.seen.iter().filter_map(move |(at, row)| {
            let name = outside([at, after(place, row.place.as_deref()?)?].concat());
            // A later mount may cover it, also with the same place
            match self.at(&name) {
                At::Place { path, read_only } if inside(&path) == place => Some((name, read_only)),
                _ => None,
            }
        })
    }
    /// A name of `place`: `hint` if it is one. None: this process does not see the place.
    pub fn name_of(&self, place: &str, hint: &str) -> Option<String> {
        if matches!(self.at(hint), At::Place { path, .. } if path == place) {
            return Some(hint.to_owned());
        }
        self.names(place).next().map(|(name, _)| name)
    }
    /// Whether `place` has a name by which it may be changed.
    pub fn writable(&self, place: &str) -> bool {
        self.names(place).any(|(_, read_only)| !read_only)
    }
    /// Whether something is mounted at `name`, and whether below it.
    pub fn mounted(&self, name: &str) -> (bool, bool) {
        let name = inside(name);
        (self.seen.contains_key(name), self.seen.keys().any(|at| after(at, name).is_some_and(|rest| !rest.is_empty())))
    }
    /// What is mounted in the directory `name`: the last part of each name, and its place.
    pub fn listed<'a>(&'a self, name: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> + 'a {
        let name = inside(name);
        self.seen.iter().filter_map(move |(at, row)| {
            let last = after(at, name)?.strip_prefix('/')?;
            let place = row.place.as_deref()?;
            (!last.contains('/')).then_some((last, if place.is_empty() { "/" } else { place }))
        })
    }

    /// What is at `name` and below it, as something to mount.
    fn part(&self, name: &str, read_only: bool) -> BTreeMap<String, Row> {
        let name = inside(name);
        let (row, rest) = self.row(name);
        let mut rows = BTreeMap::from([(String::new(), Row { place: row.place.as_ref().map(|p| [p, rest].concat()), read_only: row.read_only || read_only })]);
        for (at, row) in &self.seen {
            if let Some(under) = after(at, name).filter(|under| !under.is_empty()) {
                rows.insert(under.to_owned(), Row { place: row.place.clone(), read_only: row.read_only || read_only });
            }
        }
        rows
    }
    /// The same for a process that is to have a table of its own: one mount, so that nothing it takes away shows what that covered.
    pub fn own(&self) -> View {
        View::one(self.seen.clone())
    }
    /// The table with these mounts, all at once. What it binds are names of this one.
    pub fn next(&self, wants: &[Want]) -> Result<View, Refused> {
        let mut kept = vec![false; self.mounts.len()];
        let mut mounts = Vec::new();
        for want in wants {
            let (at, rows) = match want {
                Want::Keep { mount, at, read_only } => {
                    let old = self.mounts.get(*mount).ok_or(Refused::Invalid)?;
                    if std::mem::replace(&mut kept[*mount], true) {
                        return Err(Refused::Invalid);
                    }
                    let mut rows = old.rows.clone();
                    rows.values_mut().for_each(|row| row.read_only |= read_only);
                    (at, rows)
                }
                Want::Bind { at, from, read_only } => (at, self.part(from, *read_only)),
                Want::Private { at, place } if is_private_root(place) => (at, BTreeMap::from([(String::new(), Row { place: Some(place.clone()), read_only: false })])),
                Want::Private { .. } => return Err(Refused::Invalid),
            };
            if !is_below(inside(at)) || matches!(want, Want::Bind { from, .. } if !is_below(inside(from))) {
                return Err(Refused::Invalid);
            }
            mounts.push(Mount { at: inside(at).to_owned(), rows });
        }
        View::of(mounts)
    }
    /// As a checkpoint has it: texts, each with a zero after it. `M` and a name begin a mount; then come its rows, the name below it after `W` (to write),
    /// `R` (to read) or `X` (closed), and but for `X` the place.
    pub fn text(&self) -> String {
        let mut text = String::new();
        let mut put = |parts: &[&str]| {
            parts.iter().for_each(|part| text.push_str(part));
            text.push('\0');
        };
        for Mount { at, rows } in &self.mounts {
            put(&["M", at]);
            for (under, Row { place, read_only }) in rows {
                match place {
                    None => put(&["X", under]),
                    Some(place) => {
                        put(&[if *read_only { "R" } else { "W" }, under]);
                        put(&[place]);
                    }
                }
            }
        }
        text
    }
    /// None: it is none that `text` gives.
    pub fn read(text: &str) -> Option<View> {
        let mut parts = text.strip_suffix('\0')?.split('\0');
        let mut mounts: Vec<Mount> = Vec::new();
        while let Some(part) = parts.next() {
            let path = part.get(1..).filter(|path| is_below(path))?;
            match (part.as_bytes()[0], mounts.last_mut()) {
                (b'M', _) => mounts.push(Mount { at: path.to_owned(), rows: BTreeMap::new() }),
                (kind @ (b'W' | b'R' | b'X'), Some(mount)) => {
                    let place = if kind == b'X' { None } else { Some(parts.next().filter(|place| is_place(place))?.to_owned()) };
                    mount.rows.insert(path.to_owned(), Row { place, read_only: kind == b'R' });
                }
                _ => return None,
            }
        }
        if mounts.iter().any(|m| !m.rows.contains_key("")) {
            return None;
        }
        View::of(mounts).ok().filter(|view| view.text() == text)
    }
}

#[cfg(test)]
mod tests;
