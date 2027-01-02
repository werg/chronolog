//! Lists in order, in place of the library's trees and sorts. Those are compiled anew for each type that they hold, and whoever loads the module loads every copy. Here
//! what needn't know the type is there once. To put something at the end of a list costs nothing, and anywhere else it moves all that comes after.
use alloc::{vec, vec::Vec};
use core::{borrow::Borrow, cmp::Ordering, mem::swap, ops::Deref};

/// Where each of `n` has to come from so that they stand in order, those that are equal as they stood. Empty: they do already. `later`: whether the first of two comes after the
/// second.
fn order(n: usize, later: &dyn Fn(usize, usize) -> bool) -> Vec<usize> {
    if (1..n).all(|i| !later(i - 1, i)) {
        return Vec::new();
    }
    // (one piece of memory, which goes back as a whole)
    let mut all = vec![0; 2 * n];
    let (mut from, mut to) = all.split_at_mut(n);
    for (i, p) in from.iter_mut().enumerate() {
        *p = i
    }
    let (mut run, mut swapped) = (1, false);
    while run < n {
        for (old, new) in from.chunks(2 * run).zip(to.chunks_mut(2 * run)) {
            let (mut a, mut b) = old.split_at(run.min(old.len()));
            for p in new {
                let some = if a.is_empty() || (!b.is_empty() && later(a[0], b[0])) { &mut b } else { &mut a };
                *p = some[0];
                *some = &some[1..]
            }
        }
        swap(&mut from, &mut to);
        swapped = !swapped;
        run *= 2
    }
    if swapped {
        to.copy_from_slice(from)
    }
    all.truncate(n);
    all
}
/// Those that are equal stay as they stood.
pub fn sort_by<T>(all: &mut [T], cmp: impl Fn(&T, &T) -> Ordering) {
    let mut from = order(all.len(), &|a, b| cmp(&all[a], &all[b]) == Ordering::Greater);
    // Round by round: each goes to its place, and what stood there to where the next one comes from
    for i in 0..from.len() {
        let mut at = i;
        while from[at] != i {
            let next = from[at];
            all.swap(at, next);
            from[at] = at;
            at = next
        }
        from[at] = at
    }
}

/// Where something stands among `n` in order, or else where it would. The last is looked at first: what comes in order goes behind it.
fn find(n: usize, is: &dyn Fn(usize) -> Ordering) -> Result<usize, usize> {
    let (mut from, mut to, mut i) = (0, n, n.saturating_sub(1));
    while from < to {
        match is(i) {
            Ordering::Equal => return Ok(i),
            Ordering::Less => from = i + 1,
            Ordering::Greater => to = i,
        }
        i = (from + to) / 2
    }
    Err(from)
}

/// Each once, in order.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Set<K>(Vec<K>);
impl<K> Default for Set<K> {
    fn default() -> Self {
        Set(Vec::new())
    }
}
impl<K> Deref for Set<K> {
    type Target = [K];
    fn deref(&self) -> &[K] {
        &self.0
    }
}
impl<K> IntoIterator for Set<K> {
    type Item = K;
    type IntoIter = vec::IntoIter<K>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}
impl<K: Ord> From<Vec<K>> for Set<K> {
    fn from(mut all: Vec<K>) -> Self {
        sort_by(&mut all, |a, b| a.cmp(b));
        all.dedup();
        Set(all)
    }
}
impl<K: Ord> Set<K> {
    pub fn new() -> Self {
        Self::default()
    }
    fn find<Q: Ord + ?Sized>(&self, k: &Q) -> Result<usize, usize>
    where
        K: Borrow<Q>,
    {
        find(self.0.len(), &|i| {
            let other: &Q = self.0[i].borrow();
            Ord::cmp(other, k)
        })
    }
    pub fn contains<Q: Ord + ?Sized>(&self, k: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        self.find(k).is_ok()
    }
    /// Whether it is new there.
    pub fn insert(&mut self, k: K) -> bool {
        let at = self.find(&k);
        if let Err(i) = at {
            self.0.insert(i, k)
        }
        at.is_err()
    }
    /// Whether it was there.
    pub fn remove<Q: Ord + ?Sized>(&mut self, k: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        let at = self.find(k);
        if let Ok(i) = at {
            self.0.remove(i);
        }
        at.is_ok()
    }
    pub fn extend(&mut self, more: impl IntoIterator<Item = K>) {
        for k in more {
            self.insert(k);
        }
    }
    pub fn retain(&mut self, keep: impl FnMut(&K) -> bool) {
        self.0.retain(keep)
    }
    pub fn into_vec(self) -> Vec<K> {
        self.0
    }
}

/// A value for each key, in the order of the keys. Of two for one key the last stays.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Map<K, V>(Vec<(K, V)>);
impl<K, V> Default for Map<K, V> {
    fn default() -> Self {
        Map(Vec::new())
    }
}
impl<K, V> Deref for Map<K, V> {
    type Target = [(K, V)];
    fn deref(&self) -> &[(K, V)] {
        &self.0
    }
}
impl<K, V> IntoIterator for Map<K, V> {
    type Item = (K, V);
    type IntoIter = vec::IntoIter<(K, V)>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}
impl<K: Ord, V> From<Vec<(K, V)>> for Map<K, V> {
    fn from(mut all: Vec<(K, V)>) -> Self {
        sort_by(&mut all, |a, b| a.0.cmp(&b.0));
        // (`dedup_by` drops the later one: it changes places with the one before it)
        all.dedup_by(|later, first| {
            let same = later.0 == first.0;
            if same {
                swap(later, first)
            }
            same
        });
        Map(all)
    }
}
impl<K: Ord, V> FromIterator<(K, V)> for Map<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(all: I) -> Self {
        list(all).into()
    }
}
impl<K: Ord, V, const N: usize> From<[(K, V); N]> for Map<K, V> {
    fn from(all: [(K, V); N]) -> Self {
        Vec::from(all).into()
    }
}
impl<K: Ord, V> Map<K, V> {
    pub fn new() -> Self {
        Self::default()
    }
    fn find<Q: Ord + ?Sized>(&self, k: &Q) -> Result<usize, usize>
    where
        K: Borrow<Q>,
    {
        find(self.0.len(), &|i| {
            let other: &Q = self.0[i].0.borrow();
            Ord::cmp(other, k)
        })
    }
    pub fn get<Q: Ord + ?Sized>(&self, k: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        self.find(k).ok().map(|i| &self.0[i].1)
    }
    pub fn insert(&mut self, k: K, v: V) {
        match self.find(&k) {
            Ok(i) => self.0[i].1 = v,
            Err(i) => self.0.insert(i, (k, v)),
        }
    }
    /// The value of this key, which begins as nothing.
    pub fn or_default(&mut self, k: K) -> &mut V
    where
        V: Default,
    {
        let i = match self.find(&k) {
            Ok(i) => i,
            Err(i) => {
                self.0.insert(i, (k, V::default()));
                i
            }
        };
        &mut self.0[i].1
    }
    pub fn remove<Q: Ord + ?Sized>(&mut self, k: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        let i = self.find(k).ok()?;
        Some(self.0.remove(i).1)
    }
    pub fn extend(&mut self, more: impl IntoIterator<Item = (K, V)>) {
        for (k, v) in more {
            self.insert(k, v)
        }
    }
    pub fn retain(&mut self, mut keep: impl FnMut(&K, &V) -> bool) {
        self.0.retain(|(k, v)| keep(k, v))
    }
    pub fn keys(&self) -> impl Iterator<Item = &K> + '_ {
        self.0.iter().map(|e| &e.0)
    }
    pub fn into_vec(self) -> Vec<(K, V)> {
        self.0
    }
}

/// All of them, as `collect` gives them: that is compiled once for each way to come by them, and most of this once for each type.
pub fn list<T>(from: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut from = from.into_iter();
    let least = from.size_hint().0;
    fill(least, &mut || from.next())
}
fn fill<T>(least: usize, next: &mut dyn FnMut() -> Option<T>) -> Vec<T> {
    let mut all = Vec::with_capacity(least);
    while let Some(one) = next() {
        all.push(one)
    }
    all
}
