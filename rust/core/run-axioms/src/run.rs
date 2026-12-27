//! A sealed run, for a program that may read it (docs/HIDDEN_CODE.md): its journal, its proof, and those of its fields that the run's owner opens to this program. In a sealed
//! proof of this program they stay hidden, the other proof is a part of it, and it says of the run what it is made for.
use chronolog_sealed_guest::state::{commit, hex, Hash, Reader};
use alloc::{format, string::String, vec::Vec};
use sha2::{Digest, Sha256};

/// The fields of a sealed journal, in its order.
pub const FIELDS: [&str; 13] =
    ["args", "context", "effects", "environment", "fuel", "input", "limits", "module", "outcome", "programs", "reads", "stderr", "stdout"];
/// All that a run is given besides its input: another program, script, file, package or time makes another code of it.
const CODE: [&str; 7] = ["args", "context", "environment", "limits", "module", "programs", "reads"];

pub struct SealedRun<'a> {
    /// SHA-256 of the journal, which a proof of the run commits.
    pub journal: Hash,
    /// What a proof of the run is for.
    pub purpose: Hash,
    text: String,
    receipt: &'a [u8],
    opened: [Option<&'a [u8]>; 13],
}
impl<'a> SealedRun<'a> {
    /// The rules that it ran by, its reference image, its purpose, 13 commitments, how many are opened, each by its number, key and value, and
    /// the receipt. None if one of them isn't what the journal commits. Whether there was such a run at all, `proven` says.
    pub fn read(r: &mut Reader<'a>) -> Option<Self> {
        let rules = core::str::from_utf8(r.value()?).ok().filter(|t| t.bytes().all(|b| b.is_ascii_alphanumeric() || b"-/.".contains(&b)))?;
        let (reference, purpose) = (r.hash()?, r.hash()?);
        let mut text = format!("{{\"format\":\"chronolog-wasi-process-sealed/v1\",\"reference\":\"{}\",\"profile\":\"wasi-proc-v3\",\"io\":\"posix/v1\",\"rules\":\"{rules}\",\"purpose\":\"{}\",\"sealed\":{{", hex(&reference), hex(&purpose));
        let mut sealed = [[0; 32]; 13];
        for (i, field) in FIELDS.iter().enumerate() {
            sealed[i] = r.hash()?;
            text += &format!("{}\"{field}\":\"{}\"", if i == 0 { "" } else { "," }, hex(&sealed[i]));
        }
        text += "}}";
        let mut opened = [None; 13];
        for _ in 0..r.number()? {
            let (at, key, value) = (r.number()? as usize, r.hash()?, r.value()?);
            let domain = b"chronolog-wasi-seal/v1";
            let digest = Sha256::new().chain_update((domain.len() as u32).to_be_bytes()).chain_update(domain).chain_update([0]).chain_update(key).chain_update(value).finalize();
            if *sealed.get(at)? != <Hash>::from(digest) || opened[at].is_some() {
                return None;
            }
            opened[at] = Some(value);
        }
        Some(SealedRun { journal: Sha256::digest(text.as_bytes()).into(), purpose, text, receipt: r.value()?, opened })
    }
    /// Whether the run was proved, by the reference image or by that of a program that everybody knows.
    pub fn proven(&self, image: Option<&Hash>) -> bool {
        chronolog_sealed_guest::holds(self.receipt, self.text.as_bytes(), image)
    }
    pub fn field(&self, name: &str) -> Option<&'a [u8]> {
        self.opened[FIELDS.iter().position(|f| *f == name)?]
    }
    /// Whether it ended well. A run that didn't has no output.
    pub fn exited(&self) -> bool {
        self.field("outcome") == Some(b"{\"exitCode\":0,\"outcome\":\"exit\"}")
    }
    /// What the log knows of the code. Two runs of one code on one input have the same output.
    pub fn code(&self, key: &Hash) -> Option<Hash> {
        let mut all = Vec::new();
        for name in CODE {
            let value = self.field(name)?;
            all.extend_from_slice(&(value.len() as u32).to_le_bytes());
            all.extend_from_slice(value);
        }
        Some(commit(key, &all))
    }
}

