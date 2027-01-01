//! The words by which a batch program asks its runner (docs/BATCH_PROGRAMS.md, "The words").
mod raw {
    #[link(wasm_import_module = "state")]
    extern "C" {
        pub fn topic(name: *const u8, size: usize) -> u32;
        pub fn get(topic: u32, path: *const u8, size: usize) -> i32;
        pub fn soon(topic: u32, path: *const u8, size: usize);
        pub fn answer(to: *mut u8);
        pub fn has(topic: u32, path: *const u8, size: usize) -> u32;
        pub fn size(topic: u32, path: *const u8, size: usize) -> i64;
        pub fn list(topic: u32, path: *const u8, size: usize, most: u32, after: *const u8, after_size: usize) -> i32;
        pub fn differ(path: *const u8, size: usize, most: u32, after: *const u8, after_size: usize) -> i32;
        pub fn set(topic: u32, path: *const u8, size: usize, value: *const u8, value_size: usize);
        pub fn drop(topic: u32, path: *const u8, size: usize);
        pub fn r#move(topic: u32, from: *const u8, from_size: usize, to: *const u8, to_size: usize);
        pub fn offer(topic: u32, path: *const u8, size: usize, value: *const u8, value_size: usize);
        pub fn add(topic: u32, path: *const u8, size: usize, value: *const u8, value_size: usize);
        pub fn at_most(topic: u32, path: *const u8, size: usize, most: *const u8, most_size: usize) -> u32;
        pub fn signed(by: *const u8, message: *const u8, size: usize, signature: *const u8, signature_size: usize) -> u32;
        pub fn ask(program: *const u8, program_size: usize, message: *const u8, size: usize, instructions: u64) -> i32;
        pub fn verdict(module: *const u8, message: *const u8, size: usize) -> i32;
        pub fn declared(hash: *const u8) -> u32;
    }
}

#[derive(Clone, Copy)]
pub enum Step<'a> {
    Text(&'a str),
    Bytes(&'a [u8]),
    /// A table of amounts, and an amount in it.
    Table(&'a str),
    Amount(&'a [u8]),
}
/// The amount `key` in the table `table`.
pub fn amount<'a>(table: &'a str, key: &'a [u8]) -> [Step<'a>; 2] {
    [Step::Table(table), Step::Amount(key)]
}
fn path(steps: &[Step]) -> Vec<u8> {
    let mut out = Vec::from((steps.len() as u32).to_le_bytes());
    for step in steps {
        let (kind, bytes): (&[u8], &[u8]) = match step {
            Step::Text(text) => (&[1], text.as_bytes()),
            Step::Bytes(bytes) => (&[2], *bytes),
            Step::Table(name) => (&[5, 1], name.as_bytes()),
            Step::Amount(key) => (&[4, 2], *key),
        };
        out.extend(((bytes.len() + kind.len()) as u32).to_le_bytes());
        out.extend(kind);
        out.extend(bytes);
    }
    out
}
/// What the last word gave, if its size says that it gave anything.
fn answer(size: i32) -> Option<Vec<u8>> {
    let mut out = vec![0; usize::try_from(size).ok()?];
    unsafe { raw::answer(out.as_mut_ptr()) };
    Some(out)
}
/// The steps of a list.
fn steps(mut list: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some((size, rest)) = list.split_first_chunk() {
        let (step, rest) = rest.split_at(u32::from_le_bytes(*size) as usize);
        out.push(step.into());
        list = rest;
    }
    out
}

/// By its number in this call.
#[derive(Clone, Copy)]
pub struct Topic(pub u32);
impl Topic {
    pub fn named(name: &str) -> Self {
        Self(unsafe { raw::topic(name.as_ptr(), name.len()) })
    }
    pub fn get(self, at: &[Step]) -> Option<Vec<u8>> {
        let path = path(at);
        answer(unsafe { raw::get(self.0, path.as_ptr(), path.len()) })
    }
    pub fn soon(self, at: &[Step]) {
        let path = path(at);
        unsafe { raw::soon(self.0, path.as_ptr(), path.len()) }
    }
    pub fn has(self, at: &[Step]) -> bool {
        let path = path(at);
        unsafe { raw::has(self.0, path.as_ptr(), path.len()) != 0 }
    }
    pub fn size(self, at: &[Step]) -> i64 {
        let path = path(at);
        unsafe { raw::size(self.0, path.as_ptr(), path.len()) }
    }
    pub fn list(self, at: &[Step], most: u32, after: &[u8]) -> Option<Vec<Vec<u8>>> {
        let path = path(at);
        answer(unsafe { raw::list(self.0, path.as_ptr(), path.len(), most, after.as_ptr(), after.len()) }).map(|list| steps(&list))
    }
    pub fn set(self, at: &[Step], value: &[u8]) {
        let path = path(at);
        unsafe { raw::set(self.0, path.as_ptr(), path.len(), value.as_ptr(), value.len()) }
    }
    pub fn cut(self, at: &[Step]) {
        let path = path(at);
        unsafe { raw::drop(self.0, path.as_ptr(), path.len()) }
    }
    pub fn add(self, at: &[Step], value: &[u8]) {
        let path = path(at);
        unsafe { raw::add(self.0, path.as_ptr(), path.len(), value.as_ptr(), value.len()) }
    }
    pub fn shift(self, from: &[Step], to: &[Step]) {
        let (from, to) = (path(from), path(to));
        unsafe { raw::r#move(self.0, from.as_ptr(), from.len(), to.as_ptr(), to.len()) }
    }
    pub fn offer(self, at: &[Step], value: &[u8]) {
        let path = path(at);
        unsafe { raw::offer(self.0, path.as_ptr(), path.len(), value.as_ptr(), value.len()) }
    }
    /// `most`: a whole number, as it is written.
    pub fn at_most(self, at: &[Step], most: &[u8]) -> bool {
        let path = path(at);
        unsafe { raw::at_most(self.0, path.as_ptr(), path.len(), most.as_ptr(), most.len()) != 0 }
    }
}
/// A `get` with any bytes for a path.
pub fn raw_get(topic: u32, path: &[u8]) {
    unsafe { raw::get(topic, path.as_ptr(), path.len()) };
}
pub fn differ(at: &[Step], most: u32, after: &[u8]) -> Vec<Vec<u8>> {
    let path = path(at);
    answer(unsafe { raw::differ(path.as_ptr(), path.len(), most, after.as_ptr(), after.len()) }).map_or(Vec::new(), |list| steps(&list))
}
pub fn signed(by: &[u8], message: &[u8], signature: &[u8]) -> bool {
    by.len() == 32 && unsafe { raw::signed(by.as_ptr(), message.as_ptr(), message.len(), signature.as_ptr(), signature.len()) != 0 }
}
/// Whether the fact's entry declares the content with this hash.
pub fn declared(hash: &[u8]) -> bool {
    hash.len() == 32 && unsafe { raw::declared(hash.as_ptr()) != 0 }
}
pub fn ask(program: &[u8], message: &[u8], instructions: u64) -> Option<Vec<u8>> {
    answer(unsafe { raw::ask(program.as_ptr(), program.len(), message.as_ptr(), message.len(), instructions) })
}
pub fn verdict(module: &[u8], message: &[u8]) -> Option<Vec<u8>> {
    if module.len() != 32 {
        return None;
    }
    answer(unsafe { raw::verdict(module.as_ptr(), message.as_ptr(), message.len()) })
}
