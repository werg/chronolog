use chronolog_wasi_proof_core::{
    body_walk::FuncSig,
    meter::LinkingMode,
    pausing::{
        compile_pausing_with_parts, emit_pausing_part, open_pausing, prepare_pausing_works,
        ExportedItem, FrameValue, PagesMode, PausingCode, PausingOptions, PausingPart,
    },
};

const MAX_CACHED_PROGRAMS: usize = 2;
const MAX_CACHE_BYTES: usize = 16 * 1024 * 1024;

pub struct PausingStore {
    next_key: u64,
    cached: Vec<(u64, usize, PausingCode)>,
    total_bytes: usize,
}

impl PausingStore {
    pub fn new() -> Self {
        Self { next_key: 1, cached: Vec::new(), total_bytes: 0 }
    }

    pub fn len(&self) -> usize {
        self.cached.len()
    }

    fn insert(&mut self, code: PausingCode) -> u64 {
        let key = self.next_key;
        self.next_key += 1;
        let est_bytes = code.size.max(1);
        // The newest is kept whatever its size: the caller's next call asks about it, and opening it
        // has already grown the memory to hold it
        while self.cached.len() >= MAX_CACHED_PROGRAMS
            || (!self.cached.is_empty() && self.total_bytes + est_bytes > MAX_CACHE_BYTES)
        {
            let (_, evicted_bytes, _) = self.cached.remove(0);
            self.total_bytes = self.total_bytes.saturating_sub(evicted_bytes);
        }
        self.total_bytes += est_bytes;
        self.cached.push((key, est_bytes, code));
        key
    }

    fn get(&mut self, key: u64) -> Option<&PausingCode> {
        let pos = self.cached.iter().position(|(k, _, _)| *k == key)?;
        if pos + 1 < self.cached.len() {
            let entry = self.cached.remove(pos);
            self.cached.push(entry);
        }
        self.cached.last().map(|(_, _, c)| c)
    }

    fn get_mut(&mut self, key: u64) -> Option<&mut PausingCode> {
        let pos = self.cached.iter().position(|(k, _, _)| *k == key)?;
        if pos + 1 < self.cached.len() {
            let entry = self.cached.remove(pos);
            self.cached.push(entry);
        }
        self.cached.last_mut().map(|(_, _, c)| c)
    }
}

fn pages_mode(code: u32) -> Option<PagesMode> {
    match code {
        0 => Some(PagesMode::None),
        1 => Some(PagesMode::Checked),
        2 => Some(PagesMode::Proved),
        _ => None,
    }
}

fn set_err(out: &mut Vec<u8>, msg: &str) -> i32 {
    out.clear();
    out.extend_from_slice(msg.as_bytes());
    -1
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn push_i32(out: &mut Vec<u8>, v: i32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn push_f64(out: &mut Vec<u8>, v: f64) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
    push_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}
fn push_str(out: &mut Vec<u8>, s: &str) {
    push_bytes(out, s.as_bytes());
}

struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}
impl<'a> SliceReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn f64(&mut self) -> Option<f64> {
        Some(f64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }
}

fn write_meta(out: &mut Vec<u8>, key: u64, code: &PausingCode) {
    push_u64(out, key);
    push_u32(out, code.functions() as u32);
    push_u32(out, code.whole.max_depth);
    push_u32(out, code.whole.frame_pages);
    push_i32(out, code.interrupt());
    let (mem_min, mem_max) = code.memory_limits();
    push_u32(out, mem_min);
    push_u32(out, mem_max);
    match code.table_limits() {
        None => out.push(0),
        Some((min, max)) => {
            out.push(1);
            push_u32(out, min);
            match max {
                None => out.push(0),
                Some(m) => {
                    out.push(1);
                    push_u32(out, m);
                }
            }
        }
    }
    // entries
    push_u32(out, code.entries.len() as u32);
    // In the module's order, which is part of a program's commitment
    for (name, sig) in code.export_names().filter_map(|name| Some((name, code.entries.get(name)?))) {
        push_str(out, name);
        push_bytes(out, &sig.params);
        push_bytes(out, &sig.results);
    }
    // exported
    push_u32(out, code.exported.len() as u32);
    for (name, item) in code.export_names().filter_map(|name| Some((name, code.exported.get(name)?))) {
        push_str(out, name);
        match item {
            ExportedItem::Slot(s) => {
                out.push(0);
                push_u32(out, *s);
            }
            ExportedItem::Constant(c) => {
                out.push(1);
                push_i32(out, *c);
            }
        }
    }
    // globals
    let globals = code.globals();
    push_u32(out, globals.len() as u32);
    for (idx, ty) in globals {
        push_u32(out, idx as u32);
        out.push(ty);
    }
    // export function numbers (for numberOf)
    let fnums = code.export_function_numbers();
    push_u32(out, fnums.len() as u32);
    for (name, num) in fnums {
        push_str(out, &name);
        push_i32(out, num);
    }
}

/// The heights that `prepare` gave, for the `compile` that joins the parts.
pub fn set_heights(heights: &mut Vec<u32>, input: &[u8]) {
    heights.clear();
    heights.extend(input.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])));
}

/// One part that was made elsewhere, for the `compile` that joins them. `first` begins the parts of another program.
pub fn add_part(parts: &mut Vec<PausingPart>, input: &[u8], first: bool, output: &mut Vec<u8>) -> i32 {
    output.clear();
    if first {
        parts.clear();
    }
    let Some(decoded) = decode_parts(&mut SliceReader::new(input)) else {
        return set_err(output, "invalid_parts");
    };
    parts.extend(decoded);
    1
}

fn decode_parts(r: &mut SliceReader<'_>) -> Option<Vec<PausingPart>> {
    let n = r.u32()? as usize;
    let mut parts = Vec::with_capacity(n);
    for _ in 0..n {
        let widest = r.f64()?;
        let widest_own = r.f64()?;
        let heaviest = r.u32()?;
        let n_types = r.u32()? as usize;
        let mut types = Vec::with_capacity(n_types);
        for _ in 0..n_types {
            let params = r.bytes()?.to_vec();
            let results = r.bytes()?.to_vec();
            types.push(FuncSig { params, results });
        }
        let n_ft = r.u32()? as usize;
        let mut function_types = Vec::with_capacity(n_ft);
        for _ in 0..n_ft {
            function_types.push(r.u32()?);
        }
        let n_len = r.u32()? as usize;
        let mut lengths = Vec::with_capacity(n_len);
        for _ in 0..n_len {
            lengths.push(r.u32()?);
        }
        let code = r.bytes()?.to_vec();
        let n_marks = r.u32()? as usize;
        let mut marks = Vec::with_capacity(n_marks);
        for _ in 0..n_marks {
            marks.push(r.f64()? as u64);
        }
        parts.push(PausingPart {
            widest,
            widest_own,
            heaviest,
            types,
            function_types,
            lengths,
            code,
            marks,
        });
    }
    Some(parts)
}

fn write_frame_values(out: &mut Vec<u8>, vals: &[FrameValue]) {
    push_u32(out, vals.len() as u32);
    for v in vals {
        push_i32(out, v.local);
        push_i32(out, v.height);
        out.push(v.ty);
        push_u32(out, v.at);
    }
}

pub fn compile(
    store: &mut PausingStore,
    input: &[u8],
    flags: u32,
    linking: LinkingMode,
    pages_code: u32,
    memory_max_pages: u32,
    max_depth: u32,
    stack_bytes: u64,
    parts: Vec<PausingPart>,
    prepared: Option<Vec<u32>>,
    output: &mut Vec<u8>,
) -> i32 {
    output.clear();
    let Some(pages) = pages_mode(pages_code) else {
        return set_err(output, "invalid_pages_mode");
    };
    let opts = PausingOptions {
        allow_wasi_imports: flags & 1 != 0,
        allow_proc_imports: flags & 2 != 0,
        allow_http_wait: flags & 4 != 0,
        forks: flags & 8 != 0,
        exact_trap: flags & 16 != 0,
        memory_max_bytes: u64::from(memory_max_pages) * 65_536,
        pages,
        max_depth: if flags & 32 != 0 { Some(max_depth) } else { None },
        stack_bytes: if flags & 64 != 0 { Some(stack_bytes) } else { None },
        linking,
    };
    match compile_pausing_with_parts(input, &opts, parts, prepared) {
        Ok(compiled) => {
            let mut meta_buf = Vec::new();
            let key = store.insert(compiled.code);
            if let Some(code) = store.get(key) {
                write_meta(&mut meta_buf, key, code);
            } else {
                // Re-open briefly only when source exceeded MAX_CACHE_BYTES; write_meta before dropping
                match open_pausing(&compiled.source, pages, opts.exact_trap, false) {
                    Ok(tmp) => write_meta(&mut meta_buf, key, &tmp),
                    Err(e) => return set_err(output, &e.0),
                }
            }
            // The module and its source are most of what there is: room for them at once, and not twice over
            output.reserve_exact(meta_buf.len() + compiled.bytes.len() + compiled.source.len() + 8);
            output.extend_from_slice(&meta_buf);
            push_bytes(output, &compiled.bytes);
            push_bytes(output, &compiled.source);
            1
        }
        Err(rejected) => set_err(output, &rejected.0),
    }
}

pub fn works(
    input: &[u8],
    flags: u32,
    linking: LinkingMode,
    pages_code: u32,
    memory_max_pages: u32,
    max_depth: u32,
    stack_bytes: u64,
    output: &mut Vec<u8>,
) -> i32 {
    output.clear();
    let Some(pages) = pages_mode(pages_code) else {
        return set_err(output, "invalid_pages_mode");
    };
    let opts = PausingOptions {
        allow_wasi_imports: flags & 1 != 0,
        allow_proc_imports: flags & 2 != 0,
        allow_http_wait: flags & 4 != 0,
        forks: flags & 8 != 0,
        exact_trap: flags & 16 != 0,
        memory_max_bytes: u64::from(memory_max_pages) * 65_536,
        pages,
        max_depth: if flags & 32 != 0 { Some(max_depth) } else { None },
        stack_bytes: if flags & 64 != 0 { Some(stack_bytes) } else { None },
        linking,
    };
    match prepare_pausing_works(input, &opts) {
        Ok(None) => 0,
        Ok(Some(prep)) => {
            push_u32(output, prep.heights.len() as u32);
            for h in prep.heights {
                push_u32(output, h);
            }
            push_bytes(output, &prep.outline);
            push_u32(output, prep.works.len() as u32);
            for (from, lengths, bodies) in prep.works {
                push_u32(output, from as u32);
                push_u32(output, lengths.len() as u32);
                for l in lengths {
                    push_u32(output, l);
                }
                push_bytes(output, &bodies);
            }
            1
        }
        Err(rejected) => set_err(output, &rejected.0),
    }
}

pub fn emit_part(
    input: &[u8],
    linking: LinkingMode,
    forks: bool,
    pages: u32,
    checks_code: u32,
    exact_trap: bool,
    output: &mut Vec<u8>,
) -> i32 {
    output.clear();
    let Some(checks) = pages_mode(checks_code) else {
        return set_err(output, "invalid_pages_mode");
    };
    let mut r = SliceReader::new(input);
    let Some(outline) = r.bytes() else { return set_err(output, "invalid_work"); };
    let Some(n_heights) = r.u32() else { return set_err(output, "invalid_work"); };
    let mut heights = Vec::with_capacity(n_heights as usize);
    for _ in 0..n_heights {
        let Some(h) = r.u32() else { return set_err(output, "invalid_work"); };
        heights.push(h);
    }
    let Some(from) = r.u32() else { return set_err(output, "invalid_work"); };
    let Some(n_len) = r.u32() else { return set_err(output, "invalid_work"); };
    let mut lengths = Vec::with_capacity(n_len as usize);
    for _ in 0..n_len {
        let Some(l) = r.u32() else { return set_err(output, "invalid_work"); };
        lengths.push(l);
    }
    let Some(bodies) = r.bytes() else { return set_err(output, "invalid_work"); };
    match emit_pausing_part(
        outline,
        linking,
        forks,
        pages,
        checks,
        exact_trap,
        &heights,
        from as usize,
        &lengths,
        bodies,
    ) {
        Ok(part) => {
            push_f64(output, part.widest);
            push_f64(output, part.widest_own);
            push_u32(output, part.heaviest);
            push_u32(output, part.types.len() as u32);
            for t in &part.types {
                push_bytes(output, &t.params);
                push_bytes(output, &t.results);
            }
            push_u32(output, part.function_types.len() as u32);
            for &ft in &part.function_types {
                push_u32(output, ft);
            }
            push_u32(output, part.lengths.len() as u32);
            for &l in &part.lengths {
                push_u32(output, l);
            }
            push_bytes(output, &part.code);
            push_u32(output, part.marks.len() as u32);
            for &m in &part.marks {
                push_f64(output, m as f64);
            }
            1
        }
        Err(rejected) => set_err(output, &rejected.0),
    }
}

pub fn open(
    store: &mut PausingStore,
    input: &[u8],
    pages_code: u32,
    exact_trap: bool,
    import_memory: bool,
    output: &mut Vec<u8>,
) -> i32 {
    output.clear();
    let Some(pages) = pages_mode(pages_code) else {
        return set_err(output, "invalid_pages_mode");
    };
    match open_pausing(input, pages, exact_trap, import_memory) {
        Ok(code) => {
            let key = store.next_key;
            write_meta(output, key, &code);
            let inserted = store.insert(code);
            debug_assert_eq!(inserted, key);
            1
        }
        Err(rejected) => set_err(output, &rejected.0),
    }
}

pub fn emit_cached(store: &mut PausingStore, key: u64, input: &[u8], has_parts: bool, output: &mut Vec<u8>) -> i32 {
    output.clear();
    let parts = if has_parts {
        let mut r = SliceReader::new(input);
        match decode_parts(&mut r) {
            Some(p) => p,
            None => return set_err(output, "invalid_parts"),
        }
    } else {
        Vec::new()
    };
    let Some(code) = store.get_mut(key) else {
        return -2;
    };
    match code.emit(parts, None) {
        Ok(bytes) => {
            *output = bytes;
            1
        }
        Err(rejected) => set_err(output, &rejected.0),
    }
}

pub fn frames_of_cached(store: &mut PausingStore, key: u64, number: u32, output: &mut Vec<u8>) -> i32 {
    output.clear();
    let Some(code) = store.get(key) else {
        return -2;
    };
    match code.frames_of(number as usize) {
        Ok(ff) => {
            push_u32(output, ff.layout.size);
            write_frame_values(output, &ff.layout.values);
            push_u32(output, ff.weight);
            output.push(u8::from(ff.returning));
            push_bytes(output, &ff.results);
            push_str(output, &ff.ty);
            push_u32(output, ff.sites.len() as u32);
            for (&snum, sf) in &ff.sites {
                push_u32(output, snum);
                push_u32(output, sf.size);
                output.push(u8::from(sf.between));
                match &sf.callee {
                    None => output.push(0),
                    Some((cnum, cty)) => {
                        output.push(1);
                        push_i32(output, *cnum);
                        push_str(output, cty);
                    }
                }
                write_frame_values(output, &sf.values);
            }
            1
        }
        Err(rejected) => set_err(output, &rejected.0),
    }
}

pub fn resume_module_cached(store: &mut PausingStore, key: u64, input: &[u8], output: &mut Vec<u8>) -> i32 {
    output.clear();
    let Some(code) = store.get(key) else {
        return -2;
    };
    let wanted: Vec<usize> = if input.is_empty() {
        (0..code.functions()).collect()
    } else {
        let mut r = SliceReader::new(input);
        let Some(n) = r.u32() else { return set_err(output, "invalid_wanted"); };
        let mut v = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let Some(idx) = r.u32() else { return set_err(output, "invalid_wanted"); };
            v.push(idx as usize);
        }
        v
    };
    match code.resume_module(&wanted) {
        Ok(res) => {
            push_bytes(output, &res.bytes);
            push_u32(output, res.callees.len() as u32);
            for c in res.callees {
                push_u32(output, c);
            }
            push_u32(output, res.exported.len() as u32);
            for e in res.exported {
                push_u32(output, e);
            }
            1
        }
        Err(rejected) => set_err(output, &rejected.0),
    }
}

pub fn active_data_cached(store: &mut PausingStore, key: u64, output: &mut Vec<u8>) -> i32 {
    output.clear();
    let Some(code) = store.get(key) else {
        return -2;
    };
    match code.active_data_segments() {
        Ok(segs) => {
            push_u32(output, segs.len() as u32);
            for (offset, bytes) in segs {
                push_u32(output, offset);
                push_bytes(output, &bytes);
            }
            1
        }
        Err(rejected) => set_err(output, &rejected.0),
    }
}
