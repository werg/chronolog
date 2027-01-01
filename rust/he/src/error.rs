/// Why something is refused. Every reason has its own code at the module's boundary (docs/HOMOMORPHIC.md §15.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeError {
    /// Bytes that are not the one spelling of the record, or a value out of range.
    NotCanonical,
    /// The noise bound of a result or of a share would be broken (§8.4).
    Bound,
    /// More coefficients, jobs or time than the key allows (§8.6, §10.3).
    Budget,
    /// A ciphertext or polynomial at the wrong level or in the wrong domain.
    Level,
    /// Parameter sets that do not go together, or one that cannot do what is asked.
    Set,
    /// A box that does not open, or whose seeds do not match (§5.3).
    Box,
    /// A committee, seat or rank that there is none of (§5.2).
    Committee,
    /// A plaintext that does not satisfy its predicate (§9.3).
    Predicate,
    /// A circuit or job that makes no sense (§10.1).
    Job,
    /// A value, an opening or contents of another round or kind (§8, §9).
    Kind,
    /// What somebody wants to contribute is not what the round's kind takes (§8.2).
    Value,
}

impl HeError {
    pub fn code(self) -> i32 {
        -(self as i32) - 1
    }
}
