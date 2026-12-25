//! Exact `#![no_std]` + `alloc` Rust port of `fflate@0.8.3`'s level-6 raw DEFLATE encoder
//! (`deflateSync(plain, { level: 6 })` / `deflateRawDeterministic(plain, 6)`).
//!
//! Matches `node_modules/fflate/esm/browser.js` bit-for-bit across all inputs so
//! `chronolog_proc.deflate_raw` inside `wasi-sp1-base` produces the exact same compressed
//! bytes as the JS runtime (`packages/materializer/src/wasi-proc-v3.ts`).

use alloc::vec;
use alloc::vec::Vec;

/// Fixed length extra bits (`fleb`).
const FLEB: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0, 0, 0, 0,
];

/// Fixed distance extra bits (`fdeb`).
const FDEB: [u8; 32] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 0, 0,
];

/// Code length index map (`clim`).
const CLIM: [u8; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/// 15-bit bit-reversal table equivalent (`rev[x]`).
#[inline]
const fn rev15(x: u16) -> u16 {
    x.reverse_bits() >> 1
}

/// Compile-time `revfl` table matching `freb(fleb, 2)` + `revfl[258] = 28`.
const fn make_revfl() -> [u16; 261] {
    let mut b = [0u16; 31];
    let mut start: u16 = 2;
    // In JS, `1 << eb[-1]` is `1 << undefined == 1`.
    start += 1;
    b[0] = start;
    let mut i = 1usize;
    while i < 31 {
        start += 1u16 << FLEB[i - 1];
        b[i] = start;
        i += 1;
    }
    let mut r = [0u16; 261];
    i = 1;
    while i < 30 {
        let mut j = b[i] as usize;
        let end = b[i + 1] as usize;
        while j < end {
            r[j] = (((j as u16 - b[i]) << 5) | (i as u16)) as u16;
            j += 1;
        }
        i += 1;
    }
    r[258] = 28;
    r
}

const REVFL: [u16; 261] = make_revfl();

/// O(1) exact equivalent of `revfd[d]` for `d in 1..=32768`.
#[inline]
fn revfd(d: usize) -> u32 {
    if d <= 4 {
        return (d - 1) as u32;
    }
    let dm1 = (d - 1) as u32;
    let msb = 31 - dm1.leading_zeros();
    let eb = msb - 1;
    let half = (dm1 >> eb) & 1;
    let sym = (msb << 1) | half;
    let extra = dm1 & ((1u32 << eb) - 1);
    (extra << 5) | sym
}

const fn make_flt() -> [u8; 288] {
    let mut flt = [0u8; 288];
    let mut i = 0;
    while i < 144 {
        flt[i] = 8;
        i += 1;
    }
    while i < 256 {
        flt[i] = 9;
        i += 1;
    }
    while i < 280 {
        flt[i] = 7;
        i += 1;
    }
    while i < 288 {
        flt[i] = 8;
        i += 1;
    }
    flt
}

const FLT: [u8; 288] = make_flt();
const FDT: [u8; 32] = [5u8; 32];

const fn make_fixed_map<const N: usize>(cd: &[u8; N], mb: usize) -> [u16; N] {
    let mut l = [0u16; 16];
    let mut i = 0;
    while i < N {
        let c = cd[i];
        if c != 0 {
            l[(c - 1) as usize] += 1;
        }
        i += 1;
    }
    let mut le = [0u16; 16];
    i = 1;
    while i < mb {
        le[i] = (le[i - 1] + l[i - 1]) << 1;
        i += 1;
    }
    let mut co = [0u16; N];
    i = 0;
    while i < N {
        let c = cd[i];
        if c != 0 {
            let idx = (c - 1) as usize;
            let code = le[idx];
            le[idx] = code + 1;
            co[i] = rev15(code) >> (15 - c);
        }
        i += 1;
    }
    co
}

const FLM: [u16; 288] = make_fixed_map(&FLT, 9);
const FDM: [u16; 32] = make_fixed_map(&FDT, 5);

#[inline]
const fn shft(p: usize) -> usize {
    (p + 7) >> 3
}

/// Exact integer equivalent of `Math.ceil(Math.max(8, Math.min(13, Math.log(len))) * 1.5)`.
#[inline]
fn plvl_for_len(len: usize) -> usize {
    if len <= 2_980 {
        12
    } else if len <= 5_806 {
        13
    } else if len <= 11_308 {
        14
    } else if len <= 22_026 {
        15
    } else if len <= 42_901 {
        16
    } else if len <= 83_561 {
        17
    } else if len <= 162_754 {
        18
    } else if len <= 317_003 {
        19
    } else {
        20
    }
}

/// Create Huffman encode map from code lengths (`hMap(cd, mb, 0)`).
fn h_map(cd: &[u8], mb: usize) -> Vec<u16> {
    let s = cd.len();
    let mut l = [0u16; 16];
    for &c in cd {
        if c != 0 {
            l[(c - 1) as usize] += 1;
        }
    }
    let mut le = [0u16; 16];
    for i in 1..mb {
        le[i] = (le[i - 1] + l[i - 1]) << 1;
    }
    let mut co = vec![0u16; s];
    for i in 0..s {
        let c = cd[i];
        if c != 0 {
            let idx = (c - 1) as usize;
            let code = le[idx];
            le[idx] = code.wrapping_add(1);
            co[i] = rev15(code) >> (15 - c);
        }
    }
    co
}

#[inline]
fn wbits(d: &mut [u8], p: usize, v: u32) {
    let v = v << (p & 7);
    let o = p >> 3;
    d[o] |= v as u8;
    d[o + 1] |= (v >> 8) as u8;
}

#[inline]
fn wbits16(d: &mut [u8], p: usize, v: u32) {
    let v = v << (p & 7);
    let o = p >> 3;
    d[o] |= v as u8;
    d[o + 1] |= (v >> 8) as u8;
    d[o + 2] |= (v >> 16) as u8;
}

#[derive(Clone, Copy)]
struct HNode {
    s: i32,
    f: u32,
    l: usize,
    r: usize,
}

fn ln(arena: &[HNode], id: usize, l: &mut [u16], d: usize) -> usize {
    let node = arena[id];
    if node.s == -1 {
        let dl = ln(arena, node.l, l, d + 1);
        let dr = ln(arena, node.r, l, d + 1);
        dl.max(dr)
    } else {
        l[node.s as usize] = d as u16;
        d
    }
}

/// Create code lengths from a frequency table (`hTree`).
fn h_tree(d: &[u16], mb: usize) -> (Vec<u8>, usize) {
    let mut t: Vec<usize> = Vec::new();
    let mut arena: Vec<HNode> = Vec::new();
    for (i, &freq) in d.iter().enumerate() {
        if freq != 0 {
            let id = arena.len();
            arena.push(HNode {
                s: i as i32,
                f: freq as u32,
                l: 0,
                r: 0,
            });
            t.push(id);
        }
    }
    let s = t.len();
    if s == 0 {
        return (Vec::new(), 0);
    }
    if s == 1 {
        let sym = arena[t[0]].s as usize;
        let mut v = vec![0u8; sym + 1];
        v[sym] = 1;
        return (v, 1);
    }
    let mut t2: Vec<(usize, u32)> = t
        .iter()
        .map(|&id| (arena[id].s as usize, arena[id].f))
        .collect();
    // Stable sort matches ES2019+ `Array.prototype.sort((a, b) => a.f - b.f)`.
    t.sort_by_key(|&id| arena[id].f);
    let sentinel = arena.len();
    arena.push(HNode {
        s: -1,
        f: 25001,
        l: 0,
        r: 0,
    });
    t.push(sentinel);

    let l0 = t[0];
    let r0 = t[1];
    let n0 = arena.len();
    arena.push(HNode {
        s: -1,
        f: arena[l0].f + arena[r0].f,
        l: l0,
        r: r0,
    });
    t[0] = n0;
    let mut i0: usize = 0;
    let mut i1: usize = 1;
    let mut i2: usize = 2;
    while i1 != s - 1 {
        let l = if arena[t[i0]].f < arena[t[i2]].f {
            let v = t[i0];
            i0 += 1;
            v
        } else {
            let v = t[i2];
            i2 += 1;
            v
        };
        let r = if i0 != i1 && arena[t[i0]].f < arena[t[i2]].f {
            let v = t[i0];
            i0 += 1;
            v
        } else {
            let v = t[i2];
            i2 += 1;
            v
        };
        let ni = arena.len();
        arena.push(HNode {
            s: -1,
            f: arena[l].f + arena[r].f,
            l,
            r,
        });
        t[i1] = ni;
        i1 += 1;
    }

    let max_sym = t2.last().unwrap().0;
    let mut tr = vec![0u16; max_sym + 1];
    let mut mbt = ln(&arena, t[i1 - 1], &mut tr, 0);
    if mbt > mb {
        let mut i: isize = 0;
        let mut dt: i32 = 0;
        let lft = mbt - mb;
        let cst = 1i32 << lft;
        t2.sort_by(|a, b| tr[b.0].cmp(&tr[a.0]).then_with(|| a.1.cmp(&b.1)));
        while (i as usize) < s {
            let sym = t2[i as usize].0;
            if (tr[sym] as usize) > mb {
                dt += cst - (1i32 << (mbt - tr[sym] as usize));
                tr[sym] = mb as u16;
            } else {
                break;
            }
            i += 1;
        }
        dt >>= lft;
        while dt > 0 {
            let sym = t2[i as usize].0;
            if (tr[sym] as usize) < mb {
                let old = tr[sym] as usize;
                tr[sym] += 1;
                dt -= 1i32 << (mb - old - 1);
            } else {
                i += 1;
            }
        }
        while i >= 0 && dt != 0 {
            let sym = t2[i as usize].0;
            if tr[sym] as usize == mb {
                tr[sym] -= 1;
                dt += 1;
            }
            i -= 1;
        }
        mbt = mb;
    }
    let out: Vec<u8> = tr.into_iter().map(|x| x as u8).collect();
    (out, mbt)
}

/// Length codes generation (`lc`).
fn lc(c: &[u8]) -> (Vec<u16>, usize) {
    let mut s = c.len();
    while s > 0 && c[s - 1] == 0 {
        s -= 1;
    }
    if s == 0 {
        return (vec![0u16], 1);
    }
    let mut cl = Vec::with_capacity(s);
    let mut cln: u16 = c[0] as u16;
    let mut cls: usize = 1;
    for i in 1..=s {
        if i != s && (c[i] as u16) == cln {
            cls += 1;
        } else {
            if cln == 0 && cls > 2 {
                while cls > 138 {
                    cl.push(32754);
                    cls -= 138;
                }
                if cls > 2 {
                    let v = if cls > 10 {
                        (((cls - 11) << 5) | 28690) as u16
                    } else {
                        (((cls - 3) << 5) | 12305) as u16
                    };
                    cl.push(v);
                    cls = 0;
                }
            } else if cls > 3 {
                cl.push(cln);
                cls -= 1;
                while cls > 6 {
                    cl.push(8304);
                    cls -= 6;
                }
                if cls > 2 {
                    cl.push((((cls - 3) << 5) | 8208) as u16);
                    cls = 0;
                }
            }
            while cls > 0 {
                cl.push(cln);
                cls -= 1;
            }
            cls = 1;
            if i < s {
                cln = c[i] as u16;
            }
        }
    }
    (cl, s)
}

#[inline]
fn clen(cf: &[u16], cl: &[u8]) -> usize {
    let mut l = 0usize;
    for i in 0..cl.len() {
        l += (cf[i] as usize) * (cl[i] as usize);
    }
    l
}

/// Write a stored (uncompressed) block (`wfblk`).
fn wfblk(out: &mut [u8], pos: usize, dat: &[u8]) -> usize {
    let s = dat.len();
    let o = shft(pos + 2);
    out[o] = (s & 255) as u8;
    out[o + 1] = ((s >> 8) & 255) as u8;
    out[o + 2] = out[o] ^ 255;
    out[o + 3] = out[o + 1] ^ 255;
    out[o + 4..o + 4 + s].copy_from_slice(dat);
    (o + 4 + s) * 8
}

/// Write a DEFLATE block (`wblk`), choosing stored, fixed, or dynamic Huffman identically to fflate.
#[allow(clippy::too_many_arguments)]
fn wblk(
    dat: &[u8],
    out: &mut [u8],
    is_final: u32,
    syms: &[u32],
    lf: &mut [u16; 288],
    df: &[u16; 32],
    eb: usize,
    li: usize,
    bs: usize,
    bl: usize,
    mut p: usize,
) -> usize {
    wbits(out, p, is_final);
    p += 1;
    lf[256] += 1;
    let (dlt, mlb) = h_tree(lf, 15);
    let (ddt, mdb) = h_tree(df, 15);
    let (lclt, nlc) = lc(&dlt);
    let (lcdt, ndc) = lc(&ddt);
    let mut lcfreq = [0u16; 19];
    for &v in &lclt {
        lcfreq[(v & 31) as usize] += 1;
    }
    for &v in &lcdt {
        lcfreq[(v & 31) as usize] += 1;
    }
    let (lct, mlcb) = h_tree(&lcfreq, 7);
    let mut nlcc = 19usize;
    while nlcc > 4 && lct.get(CLIM[nlcc - 1] as usize).copied().unwrap_or(0) == 0 {
        nlcc -= 1;
    }
    let flen = (bl + 5) << 3;
    let ftlen = clen(lf, &FLT) + clen(df, &FDT) + eb;
    let dtlen = clen(lf, &dlt)
        + clen(df, &ddt)
        + eb
        + 14
        + 3 * nlcc
        + clen(&lcfreq, &lct)
        + 2 * (lcfreq[16] as usize)
        + 3 * (lcfreq[17] as usize)
        + 7 * (lcfreq[18] as usize);
    if flen <= ftlen && flen <= dtlen {
        return wfblk(out, p, &dat[bs..bs + bl]);
    }
    let use_dynamic = dtlen < ftlen;
    wbits(out, p, 1 + u32::from(use_dynamic));
    p += 2;

    let dlm_storage: Vec<u16>;
    let ddm_storage: Vec<u16>;
    let (lm, ll, dm, dl): (&[u16], &[u8], &[u16], &[u8]) = if use_dynamic {
        dlm_storage = h_map(&dlt, mlb);
        ddm_storage = h_map(&ddt, mdb);
        let llm = h_map(&lct, mlcb);
        wbits(out, p, (nlc - 257) as u32);
        wbits(out, p + 5, (ndc - 1) as u32);
        wbits(out, p + 10, (nlcc - 4) as u32);
        p += 14;
        for i in 0..nlcc {
            let code_len = lct.get(CLIM[i] as usize).copied().unwrap_or(0) as u32;
            wbits(out, p + 3 * i, code_len);
        }
        p += 3 * nlcc;
        for clct in [&lclt, &lcdt] {
            for &entry in clct {
                let len = (entry & 31) as usize;
                wbits(out, p, llm[len] as u32);
                p += lct[len] as usize;
                if len > 15 {
                    wbits(out, p, ((entry >> 5) & 127) as u32);
                    p += (entry >> 12) as usize;
                }
            }
        }
        (&dlm_storage, &dlt, &ddm_storage, &ddt)
    } else {
        (&FLM, &FLT, &FDM, &FDT)
    };

    for &sym in &syms[..li] {
        if sym > 255 {
            let len = ((sym >> 18) & 31) as usize;
            wbits16(out, p, lm[len + 257] as u32);
            p += ll[len + 257] as usize;
            if len > 7 {
                wbits(out, p, (sym >> 23) & 31);
                p += FLEB[len] as usize;
            }
            let dst = (sym & 31) as usize;
            wbits16(out, p, dm[dst] as u32);
            p += dl[dst] as usize;
            if dst > 3 {
                wbits16(out, p, (sym >> 5) & 8191);
                p += FDEB[dst] as usize;
            }
        } else {
            let s = sym as usize;
            wbits16(out, p, lm[s] as u32);
            p += ll[s] as usize;
        }
    }
    wbits16(out, p, lm[256] as u32);
    p + ll[256] as usize
}

/// Exact `fflate@0.8.3` level-6 raw DEFLATE (`deflateSync(data, { level: 6 })`).
pub fn deflate_raw_level6(data: &[u8]) -> Vec<u8> {
    let s = data.len();
    let extra_blocks = if s == 0 { 0 } else { (s - 1) / 7000 + 1 };
    // +4 tail bytes so `wbits16` (`d[o + 2]`) never panics at the end of the buffer.
    let mut out = vec![0u8; s + 5 * (1 + extra_blocks) + 4];
    let mut pos: usize = 0;

    // Level 6: `deo[5] = 1048704` => nice `n = 128`, chain `c = 128`.
    const N: usize = 128;
    const C: usize = 128;

    let plvl = plvl_for_len(s);
    let msk = (1usize << plvl) - 1;
    let mut prev = vec![0u16; 32768];
    let mut head = vec![0u16; msk + 1];
    let bs1 = (plvl + 2) / 3;
    let bs2 = 2 * bs1;

    let hsh = |idx: usize| -> usize {
        ((data[idx] as usize)
            ^ ((data[idx + 1] as usize) << bs1)
            ^ ((data[idx + 2] as usize) << bs2))
            & msk
    };

    let mut syms = vec![0u32; 25000];
    let mut lf = [0u16; 288];
    let mut df = [0u16; 32];
    let mut lc_cnt: usize = 0;
    let mut eb: usize = 0;
    let mut i: usize = 0;
    let mut li: usize = 0;
    let mut wi: usize = 0;
    let mut bs: usize = 0;

    while i + 2 < s {
        let hv = hsh(i);
        let mut imod = i & 32767;
        let mut pimod = head[hv] as usize;
        prev[imod] = pimod as u16;
        head[hv] = imod as u16;

        if wi <= i {
            let rem = s - i;
            if (lc_cnt > 7000 || li > 24576) && rem > 423 {
                pos = wblk(data, &mut out, 0, &syms, &mut lf, &df, eb, li, bs, i - bs, pos);
                li = 0;
                lc_cnt = 0;
                eb = 0;
                bs = i;
                lf[..286].fill(0);
                df[..30].fill(0);
            }

            let mut l: usize = 2;
            let mut d: usize = 0;
            let mut ch = C;
            let mut dif = imod.wrapping_sub(pimod) & 32767;
            if rem > 2 && hv == hsh(i - dif) {
                let maxn = N.min(rem) - 1;
                let maxd = 32767usize.min(i);
                let ml = 258usize.min(rem);
                while dif <= maxd && imod != pimod {
                    if ch <= 1 {
                        break;
                    }
                    ch -= 1;
                    if data[i + l] == data[i + l - dif] {
                        let mut nl = 0usize;
                        while nl < ml && data[i + nl] == data[i + nl - dif] {
                            nl += 1;
                        }
                        if nl > l {
                            l = nl;
                            d = dif;
                            if nl > maxn {
                                break;
                            }
                            let mmd = dif.min(nl - 2);
                            let mut md = 0usize;
                            for j in 0..mmd {
                                let ti = (i - dif + j) & 32767;
                                let pti = prev[ti] as usize;
                                let cd = ti.wrapping_sub(pti) & 32767;
                                if cd > md {
                                    md = cd;
                                    pimod = ti;
                                }
                            }
                        }
                    }
                    imod = pimod;
                    pimod = prev[imod] as usize;
                    dif += imod.wrapping_sub(pimod) & 32767;
                }
            }

            if d != 0 {
                let rfl = REVFL[l] as u32;
                let rfd = revfd(d);
                syms[li] = 268_435_456u32 | (rfl << 18) | rfd;
                li += 1;
                let lin = (rfl & 31) as usize;
                let din = (rfd & 31) as usize;
                eb += (FLEB[lin] as usize) + (FDEB[din] as usize);
                lf[257 + lin] += 1;
                df[din] += 1;
                wi = i + l;
                lc_cnt += 1;
            } else {
                let b = data[i];
                syms[li] = b as u32;
                li += 1;
                lf[b as usize] += 1;
            }
        }
        i += 1;
    }

    i = i.max(wi);
    while i < s {
        let b = data[i];
        syms[li] = b as u32;
        li += 1;
        lf[b as usize] += 1;
        i += 1;
    }
    pos = wblk(data, &mut out, 1, &syms, &mut lf, &df, eb, li, bs, i - bs, pos);
    out.truncate(shft(pos));
    out
}
