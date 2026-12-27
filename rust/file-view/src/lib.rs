//! What a process sees of the files. A `View` is a table from names to places: a name is a path as the process says it, a place is where the host has
//! it. `..` and symbolic links are taken by the host, on names; only what comes out is a place. So nothing a process says names what its table does not.
//!
//! A place is a path of the job (`/mnt/a`, `/pkg/x`, `/dev/null`), or lies in a private file system of a view (`tmpfs1/a`), which no path names: paths
//! begin with a slash. The root is the empty text in here, for both.
//!
//! A new table is made of an old one (`next`, `own`) and has no place that the old one had not, nor one to write that the old one only read.
use std::cmp::Ordering;

#[cfg(feature = "wasm")]
mod wasm;

/// The most rows of a view, and bytes of their names and places.
pub const MAX_ROWS: usize = 1024;
pub const MAX_TEXT: usize = 256 * 1024;

/// What is at a name and below it. No place: something is there, and it is closed to this process, which is not said to be read-only.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Row {
    at: String,
    place: Option<String>,
    read_only: bool,
}

/// Something mounted: a part of an earlier table with all that was mounted in that part, by the name below `at`. The first row has the empty name.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Mount {
    at: String,
    rows: Vec<Row>,
}

/// In their order: a later mount covers what is below its name of the earlier ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    mounts: Vec<Mount>,
    /// What comes of them. The first row is the root's.
    seen: Vec<Row>,
    /// What each of these rows lies in.
    nest: Vec<Nest>,
    /// The rows with a place by the directory that they are in, and how much of their name is that directory's.
    within: Vec<(usize, usize)>,
}

/// Where a row stands among those that it lies below.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Nest {
    /// How long its name is.
    len: usize,
    /// The nearest row above it, one farther up, and how many there are.
    up: usize,
    far: usize,
    depth: usize,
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
    let Some(path) = path.strip_prefix('/') else { return path.is_empty() };
    // One pass over the bytes, since every row of a new table comes through here
    let mut start = 0;
    for (n, byte) in path.bytes().chain([b'/']).enumerate() {
        if byte == b'/' {
            if matches!(&path.as_bytes()[start..n], b"" | b"." | b"..") {
                return false;
            }
            start = n + 1;
        } else if byte == 0 {
            return false;
        }
    }
    true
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

/// How many bytes both begin with.
fn common(a: &[u8], b: &[u8]) -> usize {
    let mut same = 0;
    for (x, y) in a.chunks_exact(8).zip(b.chunks_exact(8)) {
        let differ = u64::from_le_bytes(x.try_into().unwrap()) ^ u64::from_le_bytes(y.try_into().unwrap());
        if differ != 0 {
            return same + differ.trailing_zeros() as usize / 8;
        }
        same += 8;
    }
    same + a[same..].iter().zip(&b[same..]).take_while(|(x, y)| x == y).count()
}
/// Rows are in the order of their bytes, with `/` before every other: so what is below a name comes right after it.
fn rank(path: &str, n: usize) -> u16 {
    path.as_bytes().get(n).map_or(0, |byte| if *byte == b'/' { 1 } else { *byte as u16 + 2 })
}
fn order(a: &str, b: &str) -> Ordering {
    let same = common(a.as_bytes(), b.as_bytes());
    rank(a, same).cmp(&rank(b, same))
}
/// The numbers below `count` in the order that `compare` gives them. The module has one sort for all.
fn sorted(count: usize, compare: &dyn Fn(usize, usize) -> Ordering) -> Vec<usize> {
    let mut numbers: Vec<usize> = (0..count).collect();
    numbers.sort_unstable_by(|a, b| compare(*a, *b));
    numbers
}
/// How many of `count` paths in their order come before `path`, or are it (`with`), and how much the last of these has in common with it. What both ends
/// of the range have in common with `path` is not read again.
fn search<'a>(count: usize, at: impl Fn(usize) -> &'a str, path: &str, with: bool) -> (usize, usize) {
    let (mut low, mut high, mut below, mut above) = (0, count, 0, 0);
    while low < high {
        let mid = (low + high) / 2;
        let row = at(mid);
        let known = below.min(above);
        let same = known + common(&row.as_bytes()[known..], &path.as_bytes()[known..]);
        match rank(row, same).cmp(&rank(path, same)) {
            Ordering::Less => (low, below) = (mid + 1, same),
            Ordering::Equal if with => (low, below) = (mid + 1, same),
            _ => (high, above) = (mid, same),
        }
    }
    (low, below)
}
/// Of `row` and those above it the nearest that `name` is or lies below; `row` has the first `same` bytes in common with it. The root's row has every name.
/// Takes as many steps as the logarithm of how many there are.
fn climb(nest: &[Nest], mut row: usize, same: usize, name: &str) -> usize {
    let ends = matches!(name.as_bytes().get(same), None | Some(b'/'));
    let past = |row: usize| row > 0 && (nest[row].len > same || nest[row].len == same && !ends);
    while past(row) {
        let Nest { up, far, .. } = nest[row];
        row = if past(far) { far } else { up };
    }
    row
}
/// Of names in their order, of which the first is the root's. One of several that are alike lies in the one before it.
fn nested<'a>(names: impl Iterator<Item = &'a str>) -> Vec<Nest> {
    let mut nest: Vec<Nest> = Vec::new();
    let mut last = "";
    for name in names {
        let up = if nest.is_empty() { 0 } else { climb(&nest, nest.len() - 1, common(last.as_bytes(), name.as_bytes()), name) };
        let (far, depth) = nest.get(up).map_or((0, 0), |above| {
            let next = nest[above.far];
            (if above.depth - next.depth == next.depth - nest[next.far].depth { next.far } else { up }, above.depth + 1)
        });
        nest.push(Nest { len: name.len(), up, far, depth });
        last = name;
    }
    nest
}

/// What is still free of a table.
struct Room {
    rows: usize,
    text: usize,
}
impl Room {
    fn all() -> Room {
        Room { rows: MAX_ROWS, text: MAX_TEXT }
    }
    fn take(&mut self, text: usize) -> Result<(), Refused> {
        self.rows = self.rows.checked_sub(1).ok_or(Refused::Full)?;
        self.text = self.text.checked_sub(text).ok_or(Refused::Full)?;
        Ok(())
    }
}

/// What the calls cost: *n* is the bytes given, and *log* the steps of a search among the table's rows, which are at most 11. They compare *n* with that many rows,
/// but don't read again what is known to be the same. What no call says costs nothing more than a few steps.
impl View {
    /// A few bytes read per byte of the mounts' names and places; *log* comparisons per row, each as far as two names are the same.
    fn of(mounts: Vec<Mount>) -> Result<View, Refused> {
        let mut all: Vec<(String, usize, &Row)> =
            mounts.iter().enumerate().flat_map(|(n, mount)| mount.rows.iter().map(move |row| ([mount.at.as_str(), &row.at].concat(), n, row))).collect();
        all = sorted(all.len(), &|a, b| order(&all[a].0, &all[b].0).then(a.cmp(&b))).into_iter().map(|n| (std::mem::take(&mut all[n].0), all[n].1, all[n].2)).collect();
        if all.first().is_none_or(|(name, ..)| !name.is_empty()) {
            return Err(Refused::Invalid);
        }
        let nest = nested(all.iter().map(|(name, ..)| name.as_str()));
        // The last mount at each name or above it covers the rows of those before it
        let mut covers: Vec<usize> = Vec::with_capacity(all.len());
        for (n, (_, mount, row)) in all.iter().enumerate() {
            let above = if n == 0 { 0 } else { covers[nest[n].up] };
            covers.push(if row.at.is_empty() { above.max(*mount) } else { above });
        }
        let last = |n: usize| nest.get(n + 1).is_none_or(|next| next.up != n || next.len != nest[n].len);
        let seen = all.into_iter().enumerate().filter(|(n, (_, mount, _))| last(*n) && *mount >= covers[*n])
            .map(|(_, (at, _, row))| Row { at, place: row.place.clone(), read_only: row.read_only }).collect();
        Ok(View::with(mounts, seen))
    }
    fn with(mounts: Vec<Mount>, seen: Vec<Row>) -> View {
        let nest = nested(seen.iter().map(|row| row.at.as_str()));
        let placed: Vec<(usize, usize)> = seen.iter().enumerate().filter(|(_, row)| row.place.is_some()).filter_map(|(n, row)| Some((n, row.at.rfind('/')?))).collect();
        let folder = |n: usize| &seen[placed[n].0].at[..placed[n].1];
        let within = sorted(placed.len(), &|a, b| order(folder(a), folder(b)).then(a.cmp(&b))).into_iter().map(|n| placed[n]).collect();
        View { mounts, seen, nest, within }
    }
    /// Rows in their order, each name once, the root's first.
    fn one(rows: Vec<Row>) -> View {
        View::with(vec![Mount { at: String::new(), rows: rows.clone() }], rows)
    }

    /// Every path as it is: what a process sees that has no view. Costs nothing that grows.
    pub fn whole() -> View {
        View::one(vec![Row { at: String::new(), place: Some(String::new()), read_only: false }])
    }
    /// Only what is at these paths and below them; the rest is closed. Costs reading *n*, and *log* comparisons per path.
    pub fn scoped<'a>(paths: impl Iterator<Item = &'a str>) -> View {
        let mut paths: Vec<&str> = paths.collect();
        paths = sorted(paths.len(), &|a, b| order(paths[a], paths[b])).into_iter().map(|n| paths[n]).collect();
        paths.dedup();
        let closed = paths.first().is_none_or(|path| !path.is_empty()).then(|| Row { at: String::new(), place: None, read_only: false });
        View::one(closed.into_iter().chain(paths.iter().map(|path| Row { at: path.to_string(), place: Some(path.to_string()), read_only: false })).collect())
    }

    /// How many names it has places for, or says to be closed: what a call that walks all rows can be paid by.
    pub fn rows(&self) -> usize {
        self.seen.len()
    }
    /// The last row that is not after `name`, and how much both have in common. What is below `name` is in the rows after it.
    fn find(&self, name: &str) -> (usize, usize) {
        let (count, same) = search(self.seen.len(), |n| &self.seen[n].at, name, true);
        (count - 1, same)
    }
    /// The row that says of `name`, and what the name has after it.
    fn row<'a>(&self, name: &'a str) -> (&Row, &'a str) {
        let (last, same) = self.find(name);
        let row = climb(&self.nest, last, same, name);
        (&self.seen[row], &name[self.nest[row].len..])
    }
    /// Where `name` leads, a path with neither `..` nor links in it. Costs reading *n*, *log* steps, and writing the place.
    pub fn at(&self, name: &str) -> At {
        let (Row { place, read_only, .. }, rest) = self.row(name);
        place.as_ref().map_or(At::Closed, |place| At::Place { path: outside([place, inside(rest)].concat()), read_only: *read_only })
    }
    /// A name of `place`: `hint` if it is one, else that of the first row in order that gives it one. None: this process does not see the place.
    /// Costs `at` where `hint` is one. **Else it walks all rows**: a few steps for each, and at most reading their names and places once.
    pub fn name_of(&self, place: &str, hint: &str) -> Option<String> {
        if matches!(self.at(hint), At::Place { path, .. } if path == place) {
            return Some(hint.to_owned());
        }
        let place = inside(place);
        if !self.seen.iter().any(|row| row.place.as_deref().is_some_and(|above| after(place, above).is_some())) {
            return None;
        }
        // What the place has after that of each row; but a row below it may say of that name
        let mut rests: Vec<Option<&str>> = self.seen.iter().map(|row| after(place, row.place.as_deref()?)).collect();
        for (row, Nest { up, .. }) in self.seen.iter().zip(&self.nest).skip(1) {
            if rests[*up].is_some_and(|rest| after(rest, &row.at[self.nest[*up].len..]).is_some()) {
                rests[*up] = None;
            }
        }
        self.seen.iter().zip(rests).find_map(|(row, rest)| Some(outside([&row.at, rest?].concat())))
    }
    /// Whether something is mounted at `name`, and whether below it. Costs reading *n* and *log* steps.
    pub fn mounted(&self, name: &str) -> (bool, bool) {
        let name = inside(name);
        let last = self.find(name).0;
        (self.seen[last].at == name, self.seen.get(last + 1).is_some_and(|row| after(&row.at, name).is_some()))
    }
    /// What is mounted in the directory `name`: the last part of each name, and its place. Costs reading *n*, *log* steps, and writing what it gives.
    pub fn listed<'a>(&'a self, name: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> + 'a {
        let folder = |n: usize| &self.seen[self.within[n].0].at[..self.within[n].1];
        let edge = |with: bool| search(self.within.len(), folder, inside(name), with).0;
        self.within[edge(false)..edge(true)].iter().map(|(row, folder)| {
            let Row { at, place, .. } = &self.seen[*row];
            (&at[folder + 1..], place.as_deref().filter(|place| !place.is_empty()).unwrap_or("/"))
        })
    }

    /// Everything that is mounted, in the order in which it was: its name, its place, and whether it is read-only; also what a later one covers. What came along with a bind is a mount of
    /// its own, as Linux lists it. What is closed is left out. Costs the rows of all mounts.
    pub fn mounts(&self) -> impl Iterator<Item = (String, &str, bool)> {
        self.mounts.iter().flat_map(|mount| {
            mount.rows.iter().filter_map(|row| {
                let place = row.place.as_deref()?;
                Some((outside([&mount.at[..], &row.at].concat()), if place.is_empty() { "/" } else { place }, row.read_only))
            })
        })
    }

    /// What is at `name` and below it, as rows of something to mount: the name below it, the place in two parts, and whether it is read-only.
    fn part<'a>(&'a self, name: &'a str) -> impl Iterator<Item = Part<'a>> + 'a {
        let (row, rest) = self.row(name);
        let below = self.seen[self.find(name).0 + 1..].iter().map_while(move |row| Some((after(&row.at, name)?, row.place.as_deref().map(|place| [place, ""]), row.read_only)));
        std::iter::once(("", row.place.as_deref().map(|place| [place, rest]), row.read_only)).chain(below)
    }
    /// The same for a process that is to have a table of its own: one mount, so that nothing it takes away shows what that covered. **Walks all rows**: costs
    /// copying them twice, and *log* comparisons for each.
    pub fn own(&self) -> View {
        View::one(self.seen.clone())
    }
    /// The table with these mounts, all at once. What it binds are names of this one. Costs reading *n*, and for each row of the new table (at most `MAX_ROWS`,
    /// with `MAX_TEXT`) copying it twice and *log* comparisons. It stops at the row that is too many.
    pub fn next(&self, wants: &[Want]) -> Result<View, Refused> {
        let mut kept = vec![false; self.mounts.len()];
        for want in wants {
            let valid = match want {
                Want::Keep { mount, at, .. } => is_below(inside(at)) && kept.get_mut(*mount).is_some_and(|kept| !std::mem::replace(kept, true)),
                Want::Bind { at, from, .. } => is_below(inside(at)) && is_below(inside(from)),
                Want::Private { at, place } => is_below(inside(at)) && is_private_root(place),
            };
            if !valid {
                return Err(Refused::Invalid);
            }
        }
        let mut room = Room::all();
        let mut mount = |at: &str, read_only: bool, parts: &mut dyn Iterator<Item = Part>| {
            let at = inside(at);
            let rows = parts.map(|(under, place, reads)| {
                room.take(at.len() + under.len() + place.map_or(0, |[place, rest]| place.len() + rest.len()))?;
                Ok(Row { at: under.to_owned(), place: place.map(|place| place.concat()), read_only: place.is_some() && (reads || read_only) })
            });
            Ok(Mount { at: at.to_owned(), rows: rows.collect::<Result<_, _>>()? })
        };
        View::of(wants.iter().map(|want| match want {
            Want::Keep { mount: n, at, read_only } =>
                mount(at, *read_only, &mut self.mounts[*n].rows.iter().map(|row| (row.at.as_str(), row.place.as_deref().map(|place| [place, ""]), row.read_only))),
            Want::Bind { at, from, read_only } => mount(at, *read_only, &mut self.part(inside(from))),
            Want::Private { at, place } => mount(at, false, &mut std::iter::once(("", Some([place.as_str(), ""]), false))),
        }).collect::<Result<_, _>>()?)
    }
    /// As a checkpoint has it: texts, each with a zero after it. `M` and a name begin a mount; then come its rows in their order, the name below it after `W` (to
    /// write), `R` (to read) or `X` (closed), and but for `X` the place. **Walks all rows**: costs writing the text.
    pub fn text(&self) -> String {
        let mut text = String::new();
        let mut put = |parts: &[&str]| {
            parts.iter().for_each(|part| text.push_str(part));
            text.push('\0');
        };
        for Mount { at, rows } in &self.mounts {
            put(&["M", at]);
            for Row { at, place, read_only } in rows {
                match place {
                    None => put(&["X", at]),
                    Some(place) => {
                        put(&[if *read_only { "R" } else { "W" }, at]);
                        put(&[place]);
                    }
                }
            }
        }
        text
    }
    /// None: it is none that `text` gives. Costs reading *n*, and as `next` for each row.
    pub fn read(text: &str) -> Option<View> {
        let mut parts = text.strip_suffix('\0')?.split('\0');
        let mut mounts: Vec<Mount> = Vec::new();
        let mut room = Room::all();
        while let Some(part) = parts.next() {
            let path = part.get(1..).filter(|path| is_below(path))?;
            match (part.as_bytes()[0], mounts.last_mut()) {
                (b'M', last) if last.as_ref().is_none_or(|mount| !mount.rows.is_empty()) => mounts.push(Mount { at: path.to_owned(), rows: Vec::new() }),
                (kind @ (b'W' | b'R' | b'X'), Some(Mount { at, rows })) if rows.last().map_or(path.is_empty(), |last| order(&last.at, path).is_lt()) => {
                    let place = if kind == b'X' { None } else { Some(parts.next().filter(|place| is_place(place))?.to_owned()) };
                    room.take(at.len() + path.len() + place.as_ref().map_or(0, String::len)).ok()?;
                    rows.push(Row { at: path.to_owned(), place, read_only: kind == b'R' });
                }
                _ => return None,
            }
        }
        if mounts.last()?.rows.is_empty() {
            return None;
        }
        View::of(mounts).ok()
    }
}
/// A row of what is mounted: its name, its place in two parts, and whether it is read-only.
type Part<'a> = (&'a str, Option<[&'a str; 2]>, bool);

#[cfg(test)]
mod tests;
