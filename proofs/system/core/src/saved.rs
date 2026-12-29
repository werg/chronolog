//! The state of a job between two of its steps, as bytes (docs/JOB_ENGINE.md). The engine that saves it and the proof that
//! names it are the same code, so the bytes need no other definition: each type writes its fields in the order in which it
//! lists them here. The macros take a value apart field by field, so a new field doesn't compile until it says whether it is
//! saved.
//!
//! Content that a program has changed is named by its hash, and its bytes are kept beside the state. What is stored already
//! is named as it was.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;

use crate::content::Nodes;

pub type Hash = [u8; 32];

/// What writes a state, and the bytes that it names.
#[derive(Default)]
pub struct Writer {
    pub bytes: Vec<u8>,
    pub blobs: BTreeMap<Hash, Rc<Vec<u8>>>,
}

/// What reads one. `nodes` are the content that the job was given, `blobs` what the state named when it was written.
pub struct Reader<'a> {
    pub bytes: &'a [u8],
    pub nodes: &'a Rc<Nodes>,
    pub blobs: &'a BTreeMap<Hash, Rc<Vec<u8>>>,
}

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (at, rest) = self.bytes.split_at_checked(n)?;
        self.bytes = rest;
        Some(at)
    }
}

/// Nothing where the bytes are not a state: a state is only ever read after its name was made sure of.
pub trait Saved: Sized {
    fn save(&self, w: &mut Writer);
    fn read(r: &mut Reader) -> Option<Self>;
}

macro_rules! numbers {
    ($($t:ty),*) => {$(
        impl Saved for $t {
            fn save(&self, w: &mut Writer) {
                w.bytes.extend_from_slice(&self.to_le_bytes());
            }
            fn read(r: &mut Reader) -> Option<Self> {
                Some(<$t>::from_le_bytes(r.take(size_of::<$t>())?.try_into().ok()?))
            }
        }
    )*};
}
numbers!(u8, u16, u32, u64, u128, i32, i64);

impl Saved for usize {
    fn save(&self, w: &mut Writer) {
        (*self as u64).save(w);
    }
    fn read(r: &mut Reader) -> Option<Self> {
        u64::read(r)?.try_into().ok()
    }
}

impl Saved for bool {
    fn save(&self, w: &mut Writer) {
        w.bytes.push(u8::from(*self));
    }
    fn read(r: &mut Reader) -> Option<Self> {
        match u8::read(r)? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
}

/// So many of what follows, each of which takes a byte at least.
fn count(r: &mut Reader) -> Option<usize> {
    usize::read(r).filter(|n| *n <= r.bytes.len())
}

impl Saved for String {
    fn save(&self, w: &mut Writer) {
        self.len().save(w);
        w.bytes.extend_from_slice(self.as_bytes());
    }
    fn read(r: &mut Reader) -> Option<Self> {
        let n = count(r)?;
        String::from_utf8(r.take(n)?.to_vec()).ok()
    }
}

impl<const N: usize> Saved for [u8; N] {
    fn save(&self, w: &mut Writer) {
        w.bytes.extend_from_slice(self);
    }
    fn read(r: &mut Reader) -> Option<Self> {
        r.take(N)?.try_into().ok()
    }
}

impl<T: Saved> Saved for Option<T> {
    fn save(&self, w: &mut Writer) {
        self.is_some().save(w);
        if let Some(value) = self {
            value.save(w);
        }
    }
    fn read(r: &mut Reader) -> Option<Self> {
        Some(if bool::read(r)? { Some(T::read(r)?) } else { None })
    }
}

impl<T: Saved> Saved for Box<T> {
    fn save(&self, w: &mut Writer) {
        (**self).save(w);
    }
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Box::new(T::read(r)?))
    }
}

impl<T: Saved> Saved for Rc<T> {
    fn save(&self, w: &mut Writer) {
        (**self).save(w);
    }
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Rc::new(T::read(r)?))
    }
}

macro_rules! sequences {
    ($($t:ident),*) => {$(
        impl<T: Saved> Saved for $t<T> {
            fn save(&self, w: &mut Writer) {
                self.len().save(w);
                for value in self {
                    value.save(w);
                }
            }
            fn read(r: &mut Reader) -> Option<Self> {
                (0..count(r)?).map(|_| T::read(r)).collect()
            }
        }
    )*};
}
sequences!(Vec, VecDeque);

impl<T: Saved + Ord> Saved for BTreeSet<T> {
    fn save(&self, w: &mut Writer) {
        self.len().save(w);
        for value in self {
            value.save(w);
        }
    }
    fn read(r: &mut Reader) -> Option<Self> {
        (0..count(r)?).map(|_| T::read(r)).collect()
    }
}

impl<K: Saved + Ord, V: Saved> Saved for BTreeMap<K, V> {
    fn save(&self, w: &mut Writer) {
        self.len().save(w);
        for (key, value) in self {
            key.save(w);
            value.save(w);
        }
    }
    fn read(r: &mut Reader) -> Option<Self> {
        (0..count(r)?).map(|_| Some((K::read(r)?, V::read(r)?))).collect()
    }
}

impl<A: Saved, B: Saved> Saved for (A, B) {
    fn save(&self, w: &mut Writer) {
        self.0.save(w);
        self.1.save(w);
    }
    fn read(r: &mut Reader) -> Option<Self> {
        Some((A::read(r)?, B::read(r)?))
    }
}

/// All fields of a struct.
macro_rules! saved {
    ($t:ident { $($field:ident),* $(,)? }) => {
        impl $crate::saved::Saved for $t {
            fn save(&self, w: &mut $crate::saved::Writer) {
                let Self { $($field),* } = self;
                $($crate::saved::Saved::save($field, w);)*
            }
            fn read(r: &mut $crate::saved::Reader) -> Option<Self> {
                Some(Self { $($field: $crate::saved::Saved::read(r)?),* })
            }
        }
    };
}

/// The variants of an enum, each by its number.
macro_rules! saved_enum {
    ($t:ident { $($tag:literal => $variant:ident $(($($a:ident),*))? $({ $($b:ident),* })?),* $(,)? }) => {
        impl $crate::saved::Saved for $t {
            fn save(&self, w: &mut $crate::saved::Writer) {
                match self {
                    $(Self::$variant $(($($a),*))? $({ $($b),* })? => {
                        w.bytes.push($tag);
                        $($($crate::saved::Saved::save($a, w);)*)?
                        $($($crate::saved::Saved::save($b, w);)*)?
                    })*
                }
            }
            fn read(r: &mut $crate::saved::Reader) -> Option<Self> {
                Some(match <u8 as $crate::saved::Saved>::read(r)? {
                    $($tag => {
                        $($(let $a = $crate::saved::Saved::read(r)?;)*)?
                        $($(let $b = $crate::saved::Saved::read(r)?;)*)?
                        Self::$variant $(($($a),*))? $({ $($b),* })?
                    })*
                    _ => return None,
                })
            }
        }
    };
}

/// A struct of which only a part is the job's state: the rest is what each step is given anew, or follows from it. What was
/// saved is put in place in one that was set up from the same invocation. `inner` fields are such structs themselves.
macro_rules! saved_in_place {
    ($t:ident { $($field:ident),* $(,)? } $(inner { $($inner:ident),* })? kept { $($kept:ident),* $(,)? }) => {
        impl $t {
            pub(crate) fn save_state(&self, w: &mut $crate::saved::Writer) {
                let Self { $($field,)* $($($inner,)*)? $($kept: _,)* } = self;
                $($crate::saved::Saved::save($field, w);)*
                $($($inner.save_state(w);)*)?
            }
            pub(crate) fn load_state(&mut self, r: &mut $crate::saved::Reader) -> Option<()> {
                $(self.$field = $crate::saved::Saved::read(r)?;)*
                $($(self.$inner.load_state(r)?;)*)?
                Some(())
            }
        }
    };
}

/// As its text, which keeps the order of each object's fields. Here and not beside `Json`: `rust/core/run-axioms` reads JSON
/// with that file, and has no states.
impl Saved for crate::json::Json {
    fn save(&self, w: &mut Writer) {
        let mut text = String::new();
        self.stringify(&mut text);
        text.save(w);
    }
    fn read(r: &mut Reader) -> Option<Self> {
        crate::json::parse(&String::read(r)?).ok()
    }
}
