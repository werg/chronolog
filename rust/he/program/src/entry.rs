//! What an entry brings: canonical CBOR of `[name, record]`, the name being the record's in docs/HOMOMORPHIC.md §11.1. No digest or id has the name in it but the one of a whole post.
use crate::{No, MALFORMED};
use chronolog_he::codec::*;
use chronolog_he::records::{HeHeader, HeRefuse, HeResult, HeShare};

macro_rules! entries {
    ($($name:ident),* $(,)?) => {
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum Entry { $($name($name)),* }
        impl Entry {
            pub fn encode(&self) -> Vec<u8> {
                match self { $(Entry::$name(x) => encode(&Val::Array(vec![stringify!($name).into(), x.to_val()]))),* }
            }
            pub fn decode(payload: &[u8]) -> Result<Self, No> {
                let (name, record) = decode(payload).and_then(Val::pair).map_err(|_| MALFORMED)?;
                let name = name.text().map_err(|_| MALFORMED)?;
                let read = match name.as_str() {
                    $(stringify!($name) => $name::from_val(record).map(Entry::$name),)*
                    _ => return Err(MALFORMED),
                };
                read.map_err(|_| MALFORMED)
            }
        }
        $(impl From<$name> for Entry { fn from(x: $name) -> Self { Entry::$name(x) } })*
    };
}
entries! {
    HeDeal, HeCheck, HeComplain, HeOpen, HePass, HeLack, HeHand, HeSeen, HeSubsetMsg, HeConfirm, HeDayRoot, HeWant, HeReveal, HeUnseal, HeHeader, HeRefuse, HeShare, HeResult,
}
