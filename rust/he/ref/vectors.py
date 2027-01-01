"""Writes vectors.json. README.md says what stands where.

  python3 vectors.py                     all sections, to vectors.json beside this file
  python3 vectors.py --only hash,box     some sections, to stdout
  python3 vectors.py --toy               rings of 16 for B12 and B13, to stdout: a check of this program, no vectors (`matching` keeps its real ring)
  python3 vectors.py --full --out FILE   every byte string whole, for finding the first byte that differs
"""
import argparse
import json
import sys
import time
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import cbor
import he
import mlkem

FULL = False
SETS = dict(he.SETS)


def seed(name): return sha256(b"chronolog-he-ref/v1/" + name.encode()).digest()


def blob(b):
    """A byte string: whole as hex up to 4,096 bytes, else by length, SHA-256 and its first 32 bytes."""
    return b.hex() if FULL or len(b) <= 4096 else {"len": len(b), "sha256": sha256(b).hexdigest(), "head": b[:32].hex()}


def i8(v): return blob(bytes(x & 255 for x in v))
def sparse(v): return [[i, x] for i, x in enumerate(v) if x]


def from_sparse(n, pairs):
    out = [0] * n
    for i, x in pairs:
        out[i] = x
    return out


def refuses(f):
    try:
        f()
    except ValueError:
        return True
    raise AssertionError("should have been refused")


# --- sections ---

def params():
    return {name: {"n": p.n, "q": list(p.q), "p": p.p, "psi": [he.find_psi(p.n, q) for q in p.qp], "l_s": p.l_s, "l_e": p.l_e} for name, p in SETS.items()}


def hashes():
    inputs = [b"", b"abc", bytes(range(200)), bytes(i % 251 for i in range(3000))]
    k = seed("hash-key")
    tags = ("domain roster eid kid lid lid-win key label own win-leaf win-part merkle sk-s sk-e smudge seed-commit seen seeds box box-stream box-mac lk-crs lk-pk "
            "lk-part lk-coins lk-ct lk-key reseal reseal-msg reseal-stream bgv-crs bgv-part pk ct enc-u enc-e0 enc-e1 rkg-crs rkg-u rkg-e0 rkg-e1 rkg-e2 rkg-e3 rkg1 "
            "rkg2 rkg-sum rlk pred ctx job row inputs header share").split()
    return {"key": k.hex(), "tags": {t: he.tag_key(t).hex() for t in tags},
            "cases": [{"tag": t, "x": x.hex(), "h": he.H(t, x).hex(), "prf": he.prf(k, t, x).hex(),
                       "xof": he.xof(t, x).read(200).hex(), "prf_xof": he.prfx(k, t, x).read(200).hex()} for t in ("kid", "sk-s") for x in inputs]}


def samplers():
    k, out = seed("sampler"), {"key": seed("sampler").hex(), "uniform_ntt": [], "ternary": [], "cbd21": [], "smudge": [], "subset_secret": []}
    for p in SETS.values():
        for i, q in enumerate(p.qp):
            x = k + bytes([i])
            out["uniform_ntt"].append({"set": p.name, "prime": i, "xof": ["bgv-crs", x.hex()], "out": blob(he.pack(he.uniform_ntt(p.n, q, he.xof("bgv-crs", x)), q.bit_length()))})
        for tag, name, f in (("sk-s", "ternary", lambda x: he.ternary(p.n, x)), ("sk-e", "cbd21", lambda x: he.cbd21(p.n, x))):
            x = he.prfx(k, tag, b"plain")
            v = f(x)
            out[name].append({"set": p.name, "count": p.n, "prf_xof": [tag, b"plain".hex()], "out": i8(v), "norm1": he.norm1(v), "consumed": x.consumed})
        s, e = he.subset_secret(p, k)
        out["subset_secret"].append({"set": p.name, "seed": k.hex(), "s": i8(s), "e": i8(e)})
    for b in (7, 8, 40, 63, 64, 78, 100):
        x = he.prfx(k, "smudge", he.u16(b))
        out["smudge"].append({"b": b, "prf_xof": ["smudge", he.u16(b).hex()], "out": [str(he.smudge(b, x)) for _ in range(4)]})
    return out


def ntts():
    out = []
    for p in SETS.values():
        for i, q in enumerate(p.qp):
            a = he.uniform_ntt(p.n, q, he.xof("bgv-crs", seed("ntt-a") + bytes([i])))
            b = he.uniform_ntt(p.n, q, he.xof("bgv-crs", seed("ntt-b") + bytes([i])))
            fa, w, n = he.ntt(a, q), q.bit_length(), p.n
            psi, bits = he.find_psi(n, q), n.bit_length() - 1
            for k in (0, 1, n // 2, n - 1):              # against the sum of §4.4 itself
                assert fa[k] == sum(c * pow(psi, (2 * he.brv(k, bits) + 1) * j % (2 * n), q) for j, c in enumerate(a)) % q
            c = he.intt([x * y % q for x, y in zip(fa, he.ntt(b, q))], q)
            for k in (0, 1, n - 1):                      # and the product against the negacyclic sum
                assert c[k] == sum((1 if j <= k else -1) * a[j] * b[(k - j) % n] for j in range(n)) % q
            unit = he.ntt([0, 1] + [0] * (n - 2), q)
            out.append({"set": p.name, "prime": i, "a": blob(he.pack(a, w)), "ntt_a": blob(he.pack(fa, w)), "ntt_a_first": fa[:8],
                        "b": blob(he.pack(b, w)), "a_times_b": blob(he.pack(c, w)), "ntt_x_first": unit[:8], "ntt_x": blob(he.pack(unit, w))})
    return out


def packing():
    out = []
    for w, q in ((26, he.L10.q[0]), (30, he.B13.q[0]), (31, he.B13.p)):
        v = [0, 1, q - 1, 2, q // 2, 3, 12345678, q - 2]
        b = he.pack(v, w)
        bad = bytearray(b)
        bad[0:4] = (q | (int.from_bytes(b[:4], "little") >> w << w)).to_bytes(4, "little")
        refuses(lambda: he.unpack(bytes(bad), w, 8, q))
        out.append({"w": w, "q": q, "values": v, "packed": b.hex(), "refused": bytes(bad).hex()})
    return out


def committees():
    out = []
    for n, f in ((4, 1), (7, 2), (10, 3), (13, 4)):
        c = he.Committee(n, f)
        dealers = [c.dealer(r) for r in range(c.s)]
        out.append({"n": n, "f": f, "s": c.s, "subsets": [list(a) for a in c.subsets], "dealers": dealers,
                    "redealers": [c.dealer(r, {d}) for r, d in enumerate(dealers)], "ranks_of": [c.ranks_of(i) for i in range(n)],
                    "dealers_without_seat_0": [c.dealer(r, {0}) for r in range(c.s)]})
    return out


def epoch(n=4, f=1):
    """The fixed epoch that the other sections use. Its seats really are in the order of their ids."""
    seats = sorted((seed(f"seat-id/{i}"), seed(f"dk-d/{i}") + seed(f"dk-z/{i}")) for i in range(n))
    keys = [(i, mlkem.keygen(dk)[0], dk) for i, dk in seats]
    log, number = seed("log"), 7
    digest = he.roster_digest(f, [(i, ek) for i, ek, _ in keys])
    domain = he.domain_id(log, "he")
    e = he.eid(domain, number, digest)
    return {"log": log, "number": number, "digest": digest, "he_domain": domain, "eid": e, "keys": keys, "com": he.Committee(n, f),
            "seeds": [seed(f"seed/{n}/{r}") for r in range(he.Committee(n, f).s)]}


SCOPE = {"domain": he.domain_id(seed("log"), "team"), "topic": "team/votes", "program": seed("program")}


def eid_for(n): return epoch()["eid"] if n == 4 else seed(f"eid/{n}")


def key_request(e, ps, dmax, name):
    return cbor.encode({"v": 1, "eid": e, "set": ps.name, "scope": SCOPE, "nonce": seed("nonce/" + name), "dmax": dmax, "jobs": 1, "life": 7 * he.DAY_MS, "minContributions": 1})


def label_request(e, label):
    return cbor.encode({"v": 1, "eid": e, "scope": SCOPE, "label": label, "cond": {"kind": "final", "domain": SCOPE["domain"], "at": 1767225600000}})


def ceremony():
    ep = epoch()
    key, label, sa = key_request(ep["eid"], SETS["B12"], 64, "ceremony"), label_request(ep["eid"], b"a label"), ep["seeds"][0]
    more = key_request(ep["eid"], SETS["B12"], 65, "ceremony")
    k, l = he.kid(key), he.lid(label)
    assert k != he.kid(more)                             # another budget is another key
    commits = [he.seed_commit(ep["eid"], r, s) for r, s in enumerate(ep["seeds"])]
    team = he.domain_id(ep["log"], "team/he")
    return {"n": 4, "f": 1, "log": ep["log"].hex(), "epoch": ep["number"], "seats": [{"id": i.hex(), "ek": ek.hex(), "dk_seed": dk.hex()} for i, ek, dk in ep["keys"]],
            "roster_digest": ep["digest"].hex(), "domains": [["he", ep["he_domain"].hex(), ep["eid"].hex()], ["team/he", team.hex(), he.eid(team, ep["number"], ep["digest"]).hex()]],
            "eid": ep["eid"].hex(), "seeds": [s.hex() for s in ep["seeds"]], "commits": [c.hex() for c in commits],
            "seen": [he.seen(ep["eid"], [commits[r] for r in ep["com"].ranks_of(j)]).hex() for j in range(4)],
            "key_request": key.hex(), "kid": k.hex(), "label_request": label.hex(), "lid": l.hex(), "key_seed": he.key_seed(sa, k).hex(), "label_seed": he.label_seed(sa, l).hex()}


def boxes():
    ep, coins, out = epoch(), seed("coins"), []
    for count in (1, 3, 40):                             # 40 seeds: more than one block of the stream
        (_, ek, dk), seeds = ep["keys"][2], [seed(f"boxed/{i}") for i in range(count)]
        kemct, ss = mlkem.encaps(ek, coins)
        box = he.box_seal(ep["eid"], 1, 2, ek, coins, seeds)
        assert he.box_open(ep["eid"], 1, 2, dk, box, count) == seeds == he.box_open_with_coins(ep["eid"], 1, 2, ek, coins, box, count)
        bad = box[:1090] + bytes([box[1090] ^ 1]) + box[1091:]
        refuses(lambda: he.box_open(ep["eid"], 1, 2, dk, bad, count))
        refuses(lambda: he.box_open(ep["eid"], 2, 1, dk, box, count))
        refuses(lambda: he.box_open_with_coins(ep["eid"], 1, 2, ek, seed("other"), box, count))
        out.append({"eid": ep["eid"].hex(), "from": 1, "to": 2, "ek": ek.hex(), "dk_seed": dk.hex(), "coins": coins.hex(), "seeds": [s.hex() for s in seeds],
                    "kemct_sha256": sha256(kemct).hexdigest(), "ss": ss.hex(), "box": box.hex(), "box_hash": he.box_hash(box).hex(), "refused": bad.hex()})
    low = (mlkem.Q | int.from_bytes(ek[:2], "little") >> 12 << 12).to_bytes(2, "little") + ek[2:]   # its first coefficient is q
    refuses(lambda: he.box_seal(ep["eid"], 1, 2, low, coins, seeds))
    return {"cases": out, "refused_ek": low.hex()}


def windows():
    ep, domain, window_ms, day = epoch(), SCOPE["domain"], 6 * 3600 * 1000, 20454
    per_day, com = he.DAY_MS // window_ms, ep["com"]
    lids = [he.window_lid(ep["eid"], domain, window_ms, day, w) for w in range(per_day)]
    sigmas = [[he.label_seed(sa, x) for x in lids] for sa in ep["seeds"]]
    parts = [[he.lk_part(x, y) for x, y in zip(lids, row)] for row in sigmas]
    packed = [[he.pack(p, 26) for p in row] for row in parts]
    trees = [he.day_leaves(com, i, per_day, lambda r, w: packed[r][w]) for i in range(com.n)]
    roots = {i: he.merkle_root(x) for i, x in enumerate(trees)}
    proofs = []
    for rank in range(com.s):                            # what an author of window 2 fetches, from the first f + 1 members
        members = com.subsets[rank][:com.f + 1]
        mine = {i: he.merkle_proof(trees[i], he.leaf_place(com, i, per_day, rank, 2)) for i in members}
        assert he.part_counts(com, per_day, rank, 2, packed[rank][2], roots, mine)
        assert not he.part_counts(com, per_day, rank, 2, packed[rank][1], roots, mine) and not he.part_counts(com, per_day, rank, 2, packed[rank][2], roots, {members[0]: mine[members[0]]})
        proofs.append([{"seat": i, "place": he.leaf_place(com, i, per_day, rank, 2), "path": [x.hex() for x in mine[i]]} for i in members])
    t = day * he.DAY_MS + 2 * window_ms + 5
    assert he.window_of(t, window_ms) == (day, 2)
    leaves = [seed(f"leaf/{i}") for i in range(9)]
    return {"n": com.n, "f": com.f, "eid": ep["eid"].hex(), "domain": domain.hex(), "window_ms": window_ms, "time_ms": t, "day": day, "window": 2, "per_day": per_day,
            "seeds": [s.hex() for s in ep["seeds"]], "lids": [x.hex() for x in lids],
            "lid_of_other_length": he.window_lid(ep["eid"], domain, window_ms // 2, day, 2).hex(),
            "window_seeds": [[x.hex() for x in row] for row in sigmas], "opened": he.opened_digest([row[2] for row in sigmas]).hex(),
            "parts": [[blob(x) for x in row] for row in packed], "leaves": [[x.hex() for x in row] for row in trees], "roots": [roots[i].hex() for i in range(com.n)],
            "proofs": proofs, "public_key": blob(he.pack(he.lk_sum([row[2] for row in parts]), 26)), "pkid": he.lk_pkid(lids[2], he.lk_sum([row[2] for row in parts])).hex(),
            "merkle": [{"leaves": [x.hex() for x in leaves[:n]], "root": he.merkle_root(leaves[:n]).hex()} for n in (1, 2, 3, 4, 5, 9)]}


def lkem():
    out = []
    for n, f, m in ((4, 1, seed("m1")), (7, 2, bytes(32)), (7, 2, b"\xff" * 32)):
        request = label_request(eid_for(n), f"label of {n}".encode())
        label = he.lid(request)
        sigmas = [he.label_seed(seed(f"seed/{n}/{r}"), label) for r in range(he.Committee(n, f).s)]
        parts = [he.lk_part(label, x) for x in sigmas]
        s, b = he.lk_secret(label, sigmas)
        detail = {}
        c1, c0, k = he.lk_encaps(b, label, m, detail)
        assert b == he.lk_sum(parts) and he.lk_decaps(s, b, label, c1, c0) == k
        bad = [(c0[0] + he.L10.q[0] // 2) % he.L10.q[0], *c0[1:]]
        near = [(c0[0] + 1) % he.L10.q[0], *c0[1:]]      # decrypts to the same m, and still must not open
        assert he.lk_decaps(s, b, label, c1, bad) is None and he.lk_decaps(s, b, label, c1, near) is None
        out.append({"n": n, "f": f, "request": request.hex(), "lid": label.hex(), "sigmas": [x.hex() for x in sigmas], "crs": blob(he.pack(he.lk_crs(label), 26)),
                    "part0": blob(he.pack(parts[0], 26)), "part_digests": [he.lk_part_digest(r, p).hex() for r, p in enumerate(parts)],
                    "s": i8(s), "b": blob(he.pack(b, 26)), "pkid": he.lk_pkid(label, b).hex(), "m": m.hex(), "u": i8(detail["u"]), "e1": i8(detail["e1"]),
                    "e0": i8(detail["e0"]), "coins_after_u": detail["after_u"], "ct": he.lkem_bytes(label, c1, c0).hex(), "k": k.hex(),
                    "box_id": he.box_id(he.lkem_bytes(label, c1, c0)).hex(), "not_open": [he.lkem_bytes(label, c1, x).hex() for x in (bad, near)]})
    return out


def bounds():
    out = []
    for name, p in SETS.items():
        if name == "L10":
            continue
        for n, f in ((4, 1), (7, 2), (10, 3), (13, 4)):
            for dmax in (1, 16, 64, 128, 129, 1626, 4096, 1 << 24):
                sh = he.Shape(p, he.T16, he.Committee(n, f).s, he.kappa(dmax))
                row = {"set": name, "n": n, "s": sh.s, "dmax": dmax, "kappa": sh.kappa, "nu_fresh": str(he.nu_fresh(sh)), "possible": he.possible(sh)}
                try:
                    top, b = he.nu_max(sh)
                    row |= {"nu_max": str(top), "b": b}
                except he.Refused:
                    row |= {"nu_max": None, "b": None}
                out.append(row)
    singles = [{"set": "B12", "t": str(t), "nu_fresh": str(he.nu_fresh(he.Shape(SETS["B12"], t))), "nu_max": str(he.nu_max_single(he.Shape(SETS["B12"], t)))}
               for t in (1 << 16, 1 << 24, 1 << 32)]
    rules = []
    for name, s, a, b in (("B12", 21, 1553412, 99), ("B13", 4, 12345678, 87654321), ("B13", 21, 1 << 60, 1 << 61), ("B13", 4, he.U128, 1)):
        sh = he.Shape(SETS[name], he.T16, s)
        row = {"set": name, "s": s, "a": str(a), "b": str(b), "add": str(he.nu_add(a, b)), "add_plain": str(he.nu_add_plain(a)), "neg": str(he.nu_neg(a)),
               "mul_scalar": [[k, str(he.nu_mul_scalar(a, k))] for k in (0, 1, -1, 2, 32767, -32768)],
               "mul_plain_norm1": [[k, str(he.nu_mul_plain(a, k))] for k in (0, 1, 2, 1000000)], "rho": str(he.nu_rho(sh)),
               "mod_switch_from": [[l, str(he.nu_mod_switch(sh, a, l))] for l in range(2, len(sh.ps.q) + 1)]}
        if name == "B13":
            row |= {"tensor": str(he.nu_tensor(sh, a, b)), "eps_rlk": str(he.eps_rlk(sh)), "relin_of_a": [[l, str(he.nu_relin(sh, a, l))] for l in range(1, 6)]}
        rules.append(row)
    fits = []
    for p in (SETS["B12"], SETS["B13"]):
        for level in range(1, len(p.q) + 1):
            sh = he.Shape(p)
            top = min(he.U128 - 1, (he.product(p.q[:level]) - sh.t) // (2 * sh.t))
            assert he.fits(sh, top, level) and not he.fits(sh, top + 1, level)
            fits.append({"set": p.name, "level": level, "largest": str(top)})
    return {"threshold": out, "single": singles, "rules": rules, "fits": fits, "messages": message_bounds()}


def message_bounds():
    """§8.4: [mu, signed, len] of inputs and after each operation, and whether an output is decoded."""
    def j(m): return [str(m.most), m.signed, m.len]
    n, M = 4096, he.Message
    huge, a, b, w = M(he.U128 - 5, False, 1), M(127, False, 4000), M(40, True, 90), M(9, False, 97)
    def p(*pairs): return from_sparse(n, pairs)
    plain = [p((0, 4), (1, -5)), p((0, 4), (96, 5)), p((97, 1)), p(), p((n - 1, 1))]
    return {"n": n, "inputs": [{"pred": x, "message": j(he.message_of(x, n))} for x, _ in PREDICATES], "left_out": j(he.LEFT_OUT),
            "ops": [{"op": o, "a": j(x), "b": j(y), "out": j(z)} for o, x, y, z in (
                ("add", a, b, a.add(b)), ("add", a, w, a.add(w)), ("add", huge, a, huge.add(a)), ("sub", a, w, a.sub(w)), ("add", he.LEFT_OUT, w, he.LEFT_OUT.add(w)),
                ("mul", a, w, a.mul(w, n)), ("mul", a, M(9, False, 98), a.mul(M(9, False, 98), n)), ("mul", w, b, w.mul(b, n)), ("mul", a, he.LEFT_OUT, a.mul(he.LEFT_OUT, n)), ("mul", huge, a, huge.mul(a, n)))]
            + [{"op": "scale", "a": j(x), "k": k, "out": j(x.scale(k))} for x, k in ((a, 3), (a, -3), (b, 3), (a, 0))]
            + [{"op": "pmul", "a": j(a), "p": sparse(x), "out": j(a.pmul(x))} for x in plain],
            "decoded_t16": [[*j(m), m.decodes(he.T16)] for m in (M(65535, False, 1), M(65536, False, 1), M(32767, True, 1), M(32768, True, 1))]}


def deltas():
    """The one rounding of §8.5, also at r = 2^15 mod 2^16 with r < 0, where |delta| passes tm/2."""
    out = []
    for name in ("B12", "B13"):
        for m in SETS[name].qp[1:]:
            xs = [0, 1, m - 1, m // 2, m // 2 + 1, 1 << 15, 3 << 15, m - (1 << 15), m - (3 << 15), 65536, m - 65536]
            out.append({"set": name, "m": m, "t": he.T16, "cases": [[x, str(he.delta(x, m))] for x in xs]})
    return out


def dump_ct(ct):
    return {"level": ct.level, "nu": str(ct.nu), "ctid": ct.ctid().hex(), "bytes": blob(ct.bytes())}


def messages(sh, name):
    """A dense plaintext, and the worst one: the ends of the range."""
    data = he.xof("enc-u", seed("m/" + name)).read(2 * sh.ps.n)
    dense = [int.from_bytes(data[2 * i:2 * i + 2], "little", signed=True) for i in range(sh.ps.n)]
    ends = [-(1 << 15) if i % 3 else (1 << 15) - 1 for i in range(sh.ps.n)]
    return dense, ends


def threshold_key(ps, n, f, dmax):
    request = key_request(eid_for(n), ps, dmax, f"{ps.name}/{n}")
    k = he.kid(request)
    com = he.Committee(n, f)
    sigmas = [he.key_seed(seed(f"seed/{n}/{r}"), k) for r in range(com.s)]
    sh = he.Shape(ps, he.T16, com.s, he.kappa(dmax))
    parts = [he.bgv_part(sh, k, x) for x in sigmas]
    pk = he.bgv_public(sh, k, parts)
    s = [sum(c) for c in zip(*(he.subset_secret(ps, x)[0] for x in sigmas))]
    head = {"set": ps.name, "n": n, "f": f, "s": com.s, "t": he.T16, "dmax": dmax, "kappa": sh.kappa, "request": request.hex(), "kid": k.hex(), "sigmas": [x.hex() for x in sigmas],
            "parts": [blob(he.pack_rns(p, ps.q)) for p in parts],
            "part_digests": [he.message_digest("bgv-part", r, he.pack_rns(p, ps.q)).hex() for r, p in enumerate(parts)], "public_key": blob(pk.bytes()), "pkid": pk.pkid().hex(),
            "crs": blob(he.pack_rns(he.bgv_crs(ps, k), ps.q))}
    return sh, pk, s, sigmas, head


def opened(ct, s, want, js):
    """Checks a ciphertext with the whole secret and says what it holds and how much noise there is."""
    values, noise = he.decrypt(ct, s)
    assert values == [he.centered(x, ct.sh.t) for x in want], "wrong plaintext"
    assert noise <= ct.nu, "noise above its bound"
    return {**dump_ct(ct), "noise": str(noise), "values": [[j, values[j]] for j in js]}


def threshold_open(ct, sigmas, want, js):
    shares = [he.share(ct, x, js) for x in sigmas]
    got = he.combine(ct, js, shares)
    assert got == [he.centered(want[j], ct.sh.t) for j in js]
    top, b = he.nu_max(ct.sh)
    data = [he.residues_bytes(x, ct.primes) for x in shares]
    return {"nu_max": str(top), "b": b, "j": js, "c0": he.c0_at(ct, js), "shares": shares, "share_bytes": [blob(x) for x in data],
            "share_digests": [he.share_digest(r, [x]).hex() for r, x in enumerate(data)], "values": got}


def b12(n=4, f=1):
    ps = SETS["B12"]
    sh, pk, s, sigmas, out = threshold_key(ps, n, f, 64)
    (m1, m2), js = messages(sh, "b12"), [0, 1, 5, ps.n - 1]
    detail = {}
    es = [seed("enc/1"), seed("enc/2")]
    a, b = he.encrypt(pk, m1, es[0], detail), he.encrypt(pk, m2, es[1])
    p = from_sparse(ps.n, [(0, 3), (1, -2), (ps.n - 1, 7)])

    def times(x, y): return he.schoolbook(y, x)
    ops = [("add", None, he.add(a, b), [x + y for x, y in zip(m1, m2)]), ("sub", None, he.sub(a, b), [x - y for x, y in zip(m1, m2)]),
           ("add_plain", "b", he.add_plain(a, m2), [x + y for x, y in zip(m1, m2)]), ("mul_scalar", 7, he.mul_scalar(a, 7), [7 * x for x in m1]),
           ("mul_scalar", -32768, he.mul_scalar(a, -32768), [-32768 * x for x in m1]), ("mul_scalar", 0, he.mul_scalar(a, 0), [0] * ps.n),
           ("mul_plain", sparse(p), he.mul_plain(a, p), times(m1, p)), ("mod_switch", 1, he.mod_switch(a, 1), m1), ("mod_switch", 2, he.mod_switch(b, 2), m2)]
    last = he.add(he.mul_plain(a, p), b)
    want = [x + y for x, y in zip(times(m1, p), m2)]
    refuses(lambda: he.share(he.mod_switch(a, 1), sigmas[0], js))
    i32 = lambda m: blob(b"".join(x.to_bytes(4, "little", signed=True) for x in m))
    return out | {"enc": [{"m_i32le": i32(m), "m_first": m[:8], "plaintext": blob(he.plaintext_bytes(sh, m)), "seed": e.hex(), "ct": opened(c, s, m, js)}
                          for m, e, c in ((m1, es[0], a), (m2, es[1], b))],
                  "m_rule": ["XOF enc-u, 2 bytes little-endian signed for each coefficient", seed("m/b12").hex(), "32767 where i mod 3 = 0, else -32768"],
                  "enc_coins": {"u": i8(detail["u"]), "e0": i8(detail["e0"]), "e1": i8(detail["e1"])},
                  "ops": [{"op": o, "arg": arg, "out": opened(c, s, w, js)} for o, arg, c, w in ops],
                  "threshold": {"what": "add(mul_plain(ct0, p), ct1)", "ct": opened(last, s, want, js)} | threshold_open(last, sigmas, want, js)}


def b13():
    ps = SETS["B13"]
    sh, pk, s, sigmas, out = threshold_key(ps, 4, 1, 16)
    k, js = pk.kid, [0, 7, ps.n - 1]
    one = [he.rkg_round1(sh, k, x) for x in sigmas]
    total = he.rkg_sum(one, ps.qp)
    two = [he.rkg_round2(sh, x, total) for x in sigmas]
    rlk = he.rkg_finish(sh, total, two)
    check_rlk(sh, s, rlk)
    m1 = [0] * ps.n
    m2 = list(m1)
    for i, x in ((0, 1), (1, -2), (3, 32767), (ps.n - 1, -32768)):
        m1[i] = x
    for i, x in ((0, 5), (2, 300), (ps.n - 1, -7)):
        m2[i] = x
    es = [seed("enc/3"), seed("enc/4")]
    a, b = he.encrypt(pk, m1, es[0]), he.encrypt(pk, m2, es[1])
    detail, want = {}, he.schoolbook(m1, m2)
    c = he.mul(a, b, rlk, detail)
    sq_in = he.mod_switch(a, 1)
    low = he.mul(sq_in, he.mod_switch(b, 1), rlk)        # below the top level: fewer digits
    done = he.mod_switch(c, 2)
    return out | {"job": b13_job(sh, pk, sigmas, rlk), "rkg1_sum_digest": he.rkg_sum_digest(ps, total).hex(), "relin_key_digest": he.rlk_digest(he.relin_bytes(ps, k, rlk)).hex(),
                  "rkg1_digests": [he.message_digest("rkg1", r, he.rkg_pack(ps, x)).hex() for r, x in enumerate(one)],
                  "rkg2_digests": [he.message_digest("rkg2", r, he.rkg_pack(ps, x)).hex() for r, x in enumerate(two)], "rkg1": [blob(he.rkg_pack(ps, x)) for x in one], "rkg1_sum": blob(he.rkg_pack(ps, total)),
                  "rkg2": [blob(he.rkg_pack(ps, x)) for x in two], "relin_key": blob(he.relin_bytes(ps, k, rlk)),
                  "enc": [{"m": sparse(m), "seed": e.hex(), "ct": opened(x, s, m, js)} for m, e, x in ((m1, es[0], a), (m2, es[1], b))],
                  "mul": {"nu_tensor": str(detail["nu_tensor"]), "tensor": [blob(he.pack_rns(x, ps.q)) for x in detail["tensor"]], "out": opened(c, s, want, js)},
                  "mul_at_level_4": opened(low, s, want, js), "mod_switch_2": opened(done, s, want, js),
                  "threshold": {"what": "mod_switch(mul(ct0, ct1), 2)"} | threshold_open(done, sigmas, want, js)}


def contribution(ct, pred, who):
    """(the row, its bytes): `proof` is a name of nothing."""
    ctx = he.contribution_ctx(seed("scope-topic"), seed("round"), seed(who))
    return cbor.encode({"v": 1, "ctx": ctx, "ctid": ct.ctid(), "pred": he.pred_bytes(pred), "cas": he.content_name(ct.bytes()), "proof": "cas:sha256-" + seed("proof/" + who).hex()})


def run_job(sh, pk, sigmas, given, circuit, outputs, want):
    """A job from its row to its result. `given`: (pairs of the plaintext, predicate, ok)."""
    n, com = sh.ps.n, he.Committee(4, 1)
    cts = [he.encrypt(pk, from_sparse(n, m), seed(f"contribution/{i}")) for i, (m, _, _) in enumerate(given)]
    for m, pred, _ in given:
        assert he.holds(pred, from_sparse(n, m))
    rows = [contribution(ct, pred, f"voter/{i}") for i, (ct, (_, pred, _)) in enumerate(zip(cts, given))]
    inputs = [he.input_of(row, ct, ok) for row, ct, (_, _, ok) in zip(rows, cts, given)]
    job = {"v": 1, "kid": pk.kid, "inputs": {"list": [he.path_bytes(["vote", bytes([i])]) for i in range(len(given))]}, "circuit": circuit, "outputs": outputs}
    row, steps = cbor.encode(job), ["job", 7]
    ref = he.job_ref(SCOPE["topic"], steps, row)
    header, outs = he.evaluate(job, ref, sh, inputs, RLK.get(pk.kid))
    hb = cbor.encode(header)
    hd = he.header_digest(hb)
    shares = [[he.share(ct, x, js) for ct, js, _ in outs] for x in sigmas]
    data = [[he.residues_bytes(x, ct.primes) for x, (ct, _, _) in zip(mine, outs)] for mine in shares]
    digests = [he.share_digest(r, x) for r, x in enumerate(data)]
    values = [he.combine(ct, js, [mine[i] for mine in shares], signed) for i, (ct, js, signed) in enumerate(outs)]
    assert values == want, values
    content = b"".join(b"".join(data[r]) for r in com.ranks_of(2))
    cas = he.content_name(content)
    return job, inputs, {
        "inputs": [{"m": m, "pred": p, "seed": seed(f"contribution/{i}").hex(), "ok": ok, "row": x.hex(), "ct": dump_ct(c)} for i, ((m, p, ok), x, c) in enumerate(zip(given, rows, cts))],
        "topic": SCOPE["topic"], "path": he.path_bytes(steps).hex(), "job": row.hex(), "job_ref": ref.hex(), "header": hb.hex(), "header_digest": hd.hex(),
        "outputs": [dump_ct(ct) | {"j": js, "signed": signed} for ct, js, signed in outs], "share_bytes": [[x.hex() for x in mine] for mine in data], "share_digests": [x.hex() for x in digests],
        "values": values,
        "he_header": cbor.encode({"v": 1, "job": ref, "seat": 2, "header": hd, "content": he.content_name(hb), "inputs": header["inputs"], "included": header["included"], "bits": header["bits"],
                                  "coefficients": sum(len(js) for _, js, _ in outs)}).hex(),
        "he_share": cbor.encode({"v": 1, "job": ref, "seat": 2, "header": hd, "items": [[r, digests[r]] for r in com.ranks_of(2)], "content": cas}).hex(), "he_share_content": content.hex(),
        "he_result": cbor.encode({"v": 1, "job": ref, "seat": 2, "header": hd, "values": values}).hex()}


RLK = {}


def b13_job(sh, pk, sigmas, rlk):
    """A dot product of two encrypted vectors, and a third input that is left out at the top level."""
    RLK[pk.kid] = rlk
    x, y, pred = [3, -7, 1, 0, 7, 7, -2, 5], [-1, 7, 2, 6, 0, -7, 7, 1], {"kind": "range", "lo": -7, "hi": 7, "count": 8}
    given = [(sparse(x), pred, True), (sparse(list(reversed(y))), pred, True), ([[0, 7]], pred, False)]
    dot = sum(a * b for a, b in zip(x, y))
    return run_job(sh, pk, sigmas, given, [["input", 0, 0], ["input", 1, 1], ["mul", 0, 0, 1], ["drop", 2, 0, 2]], [[2, [7]], ["each", [0]]], [[dot], [3], [1], [0]])[2]


def check_rlk(sh, s, rlk):
    """rlk_j0 + s rlk_j1 - P w_j s^2 is t times something within eps_rlk."""
    ps, qp = sh.ps, sh.ps.qp
    sh_hat = he.rns_ntt(s, qp)
    for j, (r0, r1) in enumerate(rlk):
        x = he.r_add(r0, he.r_mul(sh_hat, r1, qp), qp)
        q = ps.q[j]
        x[j] = [(a - ps.p * b * b) % q for a, b in zip(x[j], sh_hat[j])]
        values, noises = he.open_coeffs(qp, sh.t, he.inv(x, qp))
        assert not any(values) and he.norm_inf(noises) <= he.eps_rlk(sh)


def single():
    ps, out = SETS["B12"], []
    for t, d in ((1 << 16, 32), (1 << 32, 32)):
        sd = seed(f"single/{t}")
        s, pk = he.single_keygen(ps, t, sd)
        top = 7 if t == 1 << 16 else 127
        items = ps.n // d if ps.n >= d else 1
        d = min(d, ps.n)
        q = [(i * 5 + 3) % (2 * top + 1) - top for i in range(d)]
        v = [[(i * 11 + k * 3) % (2 * top + 1) - top for k in range(d)] for i in range(items)]
        query, block = from_sparse(ps.n, enumerate(reversed(q))), [x for row in v for x in row]
        ct = he.encrypt(pk, query, seed("enc/5"))
        ans = he.mul_plain(ct, block)
        values, noise = he.decrypt(ans, s)
        assert [values[i * d + d - 1] for i in range(items)] == [sum(x * y for x, y in zip(q, row)) for row in v] and noise <= ans.nu
        out.append({"set": "B12", "t": str(t), "seed": sd.hex(), "sigma": he.own_sigma(ps, t, sd).hex(), "secret_key": he.secret_key_bytes(ps, t, sd).hex(), "kid": pk.kid.hex(), "public_key": blob(pk.bytes()), "pkid": pk.pkid().hex(),
                    "d": d, "query": sparse(query), "enc_seed": seed("enc/5").hex(), "ct": dump_ct(ct), "items": block, "answer": dump_ct(ans),
                    "noise": str(noise), "values": values})
    ps = SETS["B13"]                                     # and the relinearisation key that a person makes alone
    s, pk = he.single_keygen(ps, he.T16, seed("single/65536"))
    rlk = he.single_relin(ps, seed("single/65536"))
    check_rlk(pk.sh, s, rlk)
    return {"items": out, "b13": {"seed": seed("single/65536").hex(), "sigma": he.own_sigma(ps, he.T16, seed("single/65536")).hex(), "kid": pk.kid.hex(), "public_key": blob(pk.bytes()),
                                  "relin_key": blob(he.relin_bytes(ps, pk.kid, rlk))}}


MATCH_SHAPES = [(1 << 16, 512, 1, 7, 7), (1 << 24, 512, 1, 127, 127), (1 << 24, 512, 8, 127, 127), (1 << 32, 256, 1, 127, 127), (1 << 16, 32, 128, 7, 7)]
BAD_SHAPES = [((1 << 20, 512, 1, 7, 7), "t is 2^20"), ((1 << 16, 0, 1, 7, 7), "d is 0"), ((1 << 16, 512, 0, 7, 7), "no blocks"), ((1 << 16, 241, 17, 7, 7), "blocks * d is 4097"),
              ((1 << 16, 512, 1, 0, 7), "most is 0"), ((1 << 16, 512, 1, 7, 0), "queryMost is 0"), ((1 << 16, 512, 1, 8, 8), "a score of 2^15 does not decode"),
              ((1 << 32, 512, 1, 127, 127), "the flood is too small")]


def shape_fields(x): return dict(zip(("t", "d", "blocks", "most", "queryMost"), x))


def crafted_ct(pk):
    """(0, 1) with the bound of a fresh one: it decrypts to s."""
    ps = pk.sh.ps
    return he.Ciphertext(pk.sh, pk.kid, len(ps.q), he.nu_fresh(pk.sh), [[0] * ps.n for _ in ps.q], [he.ntt([1] + [0] * (ps.n - 1), q) for q in ps.q])


def divide_by_secret(values, s, ps):
    """The items out of s * V, which is what the whole product of the crafted query decrypts to."""
    q = next(q for q in ps.q if all(he.ntt(s, q)))                            # s can be divided by there
    return [he.centered(x, q) for x in he.intt([x * he.pow_inv(y, q) % q for x, y in zip(he.ntt(values, q), he.ntt(s, q))], q)]


def matching():
    """Over the real ring always: the shapes are of B12."""
    ps, shapes = he.B12, [he.MatchShape(*x) for x in MATCH_SHAPES]
    out = {"shapes": [], "refused_shapes": [], "flood": [], "cases": [], "refused_queries": [], "tally": []}
    for x, shape in zip(MATCH_SHAPES, shapes):
        noise, room, by = shape.bounds()
        out["shapes"].append({**shape_fields(x), "bytes": he.shape_bytes(shape).hex(), "x": str(noise), "room": str(room), "flood": str(by)})
    for x, why in BAD_SHAPES:
        refuses(lambda: he.match_bounds(*x))
        out["refused_shapes"].append({**shape_fields(x), "why": why})

    key = seed("match/flood")
    for b in (1, 2, 3, (1 << 78) + 12345, shapes[2].bounds()[2]):
        for again in (False, True):                      # the first k whose first draw is taken, and the first whose is not
            for k in range(ps.n):
                stream = he.prfx(key, "match-flood", he.u16(k))
                value = he.flood(b, stream)
                if (stream.consumed > he.ceil_div((2 * b).bit_length(), 8)) == again:
                    break
            else:
                raise AssertionError("no such k")
            out["flood"].append({"b": str(b), "key": key.hex(), "k": k, "value": str(value), "rejected_first": again})

    made = {}
    for at, asked in ((0, [0]), (1, [0]), (4, [0, 5, 127])):
        shape, sd, enc, coins = shapes[at], seed(f"match/{at}"), seed(f"match/enc/{at}"), seed(f"match/coins/{at}")
        top, d = shape.query_most, shape.d
        s, pk = he.single_keygen(ps, shape.t, sd)
        q = [(i * 5 + 3) % (2 * top + 1) - top for i in range(d)]
        items = [(i * 11 + i // d * 3) % (2 * shape.most + 1) - shape.most for i in range(shape.blocks * d)]
        ct, query = he.match_query(pk, q, d, top, enc)
        detail, answers = {}, []
        for i, data in zip(asked, he.match_answer(shape, query, items, asked, coins, detail)):
            k = i * d + d - 1
            score, noise = he.match_open(s, pk, shape, data, k)
            assert score == sum(x * y for x, y in zip(q, items[i * d:i * d + d])) and noise <= shape.bounds()[1]
            answers.append({"i": i, "k": k, "flood": str(detail["floods"][len(answers)]), "bytes": blob(data), "score": score, "noise": str(noise)})
        out["cases"].append({"shape": at, "seed": sd.hex(), "secret_key": he.secret_key_bytes(ps, shape.t, sd).hex(), "kid": pk.kid.hex(), "public_key": blob(pk.bytes()), "q": q, "enc_seed": enc.hex(),
                             "query": blob(query), "items": items, "coins": coins.hex(), "asked": asked, "answers": answers})
        made[at] = s, pk, q, items, ct, query

    (_, pk0, _, _, ct0, query0), (s, pk, q, items, ct, query) = made[0], made[1]
    other = he.single_keygen(ps, shapes[1].t, seed("match/other"))[1]
    for at, why, data in ((1, "nu is one more", he.query_bytes(pk, replace(ct, nu=ct.nu + 1))),
                          (0, "level 3", he.query_bytes(pk0, he.mod_switch(ct0))),
                          (1, "a ciphertext of another key", he.query_bytes(pk, he.encrypt(other, [*reversed(q)] + [0] * (ps.n - len(q)), seed("match/enc/1")))),
                          (1, "a key of t = 2^16", query0),
                          (1, "s is 4 in the public key", he.query_bytes(replace(pk, sh=he.Shape(ps, pk.sh.t, 4)), ct)),
                          (1, "a byte after the end", query + b"\0"),
                          (1, "a field that is not known", cbor.encode({**cbor.decode(query), "x": 0}))):
        refuses(lambda: he.read_query(shapes[at], data))
        out["refused_queries"].append({"shape": at, "why": why, "bytes": blob(data)})

    bad, coins = crafted_ct(pk), seed("match/coins/crafted")
    data, = he.match_answer(shapes[1], he.query_bytes(pk, bad), items, [0], coins)
    d = shapes[1].d
    score, noise = he.match_open(s, pk, shapes[1], data, d - 1)
    assert score == sum(x * y for x, y in zip(reversed(s[:d]), items))        # one number about the items, of A's choice
    whole = divide_by_secret(he.decrypt(he.mul_plain(bad, items + [0] * (ps.n - d)), s)[0], s, ps)
    assert whole == items + [0] * (ps.n - d)                                  # and all of them, were the product given whole
    out["crafted"] = {"query": blob(he.query_bytes(pk, bad)), "coins": coins.hex(), "answer": blob(data), "score": score, "noise": str(noise), "plain_product_would_show": whole[:4]}

    def row(period, used): return {"period": period, "used": used}
    for tally, period, cap, count, want in ((None, 7, 10, 3, row(7, 3)), (row(7, 3), 7, 10, 4, row(7, 7)), (row(7, 7), 7, 10, 3, row(7, 10)), (row(7, 7), 7, 10, 4, None), (None, 7, 10, 11, None),
                                            (row(6, 10), 7, 10, 2, row(7, 2)), (row(8, 0), 7, 10, 1, None), (row(7, 10), 7, 10, 0, row(7, 10)), (None, 7, 10, 0, row(7, 0))):
        if want:
            assert he.tally_take(tally, period, cap, count) == want
        else:
            refuses(lambda: he.tally_take(tally, period, cap, count))
        out["tally"].append({"tally": tally, "period": period, "cap": cap, "count": count, "out": want})
    return out


PREDICATES = [
    ({"kind": "range", "lo": -3, "hi": 10, "count": 3}, [([(0, -3), (1, 10)], True), ([(0, -4)], False), ([(2, 11)], False), ([(3, 1)], False)]),
    ({"kind": "range", "lo": 1, "hi": 5, "count": 2}, [([(0, 1), (1, 5)], True), ([(0, 1)], False)]),
    ({"kind": "choose", "k": 4, "w": 9, "least": 1, "most": 1}, [([(3, 9)], True), ([], False), ([(0, 9), (1, 9)], False), ([(0, 1)], False), ([(4, 9)], False), ([(0, -9)], False)]),
    ({"kind": "choose", "k": 4, "w": 32767, "least": 0, "most": 2}, [([(0, 32767)], True), ([], True), ([(0, 32767), (1, 32767)], True), ([(0, 32767), (1, 32767), (2, 32767)], False)]),
    ({"kind": "monotone", "levels": 3, "limbs": 2, "bits": 4, "most": 100, "first": 0, "step": 0, "scale": 1, "budget": 0}, [
        ([(0, 4), (1, 6), (2, 15), (3, 5), (4, 15), (5, 5)], True), ([(0, 5), (1, 6)], False), ([(0, 1), (2, 2)], False), ([(0, 16)], False), ([], True), ([(0, 5), (6, 1)], False)]),
    # prices 7, 9, 11 in halves, budget 50: at most 14, 11 and 9 of it
    ({"kind": "monotone", "levels": 3, "limbs": 1, "bits": 4, "most": 15, "first": 7, "step": 2, "scale": 2, "budget": 50}, [
        ([(0, 14), (1, 11), (2, 9)], True), ([(0, 15)], False), ([(0, 12), (1, 12)], False), ([(0, 10), (1, 10), (2, 10)], False)]),
    # the largest products there can be, which pass 64 bits
    ({"kind": "monotone", "levels": 2, "limbs": 4, "bits": 8, "most": 2 ** 32 - 1, "first": 2 ** 64 - 1, "step": 2 ** 64 - 1, "scale": 2 ** 33, "budget": 2 ** 64 - 1}, [
        ([(i, 255) for i in range(8)], True)]),
    ({"kind": "monotone", "levels": 2, "limbs": 4, "bits": 8, "most": 2 ** 32 - 1, "first": 2 ** 64 - 1, "step": 2 ** 64 - 1, "scale": 2 ** 33 - 3, "budget": 2 ** 64 - 1}, [
        ([(i, 255) for i in range(8)], False), ([(i, 255) for i in range(4)], True)]),
    ({"kind": "square", "bits": 8, "limbs": 2}, [([(0, 15), (1, 15), (2, 1), (4, 14), (5, 15)], True), ([(0, 2), (2, 4)], True), ([(0, 2), (2, 5)], False), ([(0, 16)], False), ([(0, 2), (2, -12), (3, 1)], False)]),
]


def predicates():
    n, out = SETS["B12"].n, []
    for pred, cases in PREDICATES:
        for m, want in cases:
            assert he.holds(pred, from_sparse(n, m)) == want, (pred, m)
        out.append({"pred": pred, "bytes": he.pred_bytes(pred).hex(), "predid": he.predid(pred).hex(), "cases": [{"m": m, "holds": w} for m, w in cases]})
    return out


def seal_input(pk, m, e, pred, ctx):
    return cbor.encode({"v": 1, "pk": pk.bytes(), "m": he.plaintext_bytes(pk.sh, m), "seed": e, "pred": he.pred_bytes(pred), "ctx": ctx})


def seal():
    ps = SETS["B12"]
    _, pk = he.single_keygen(ps, he.T16, seed("single/65536"))
    pred, m = {"kind": "choose", "k": 4, "w": 9, "least": 1, "most": 1}, from_sparse(ps.n, [(3, 9)])
    ctx = he.contribution_ctx(seed("scope-topic"), seed("round"), seed("voter"))
    stdout, ct = he.seal_statement(pk, m, seed("enc/6"), pred, ctx)
    refuses(lambda: he.seal_statement(pk, from_sparse(ps.n, []), seed("enc/6"), pred, ctx))
    return {"subsets": 1, "key_seed": seed("single/65536").hex(), "m": sparse(m), "enc_seed": seed("enc/6").hex(), "pred": pred,
            "ctx_parts": [seed(x).hex() for x in ("scope-topic", "round", "voter")], "ctx": ctx.hex(), "input": blob(seal_input(pk, m, seed("enc/6"), pred, ctx)),
            "stdout": stdout.hex(), "ct": dump_ct(ct)}


def reseals():
    """§6.7: an old label of 4 seats, each of its seeds sealed to a new one."""
    ep, out = epoch(), []
    requests = [label_request(e, b"waits") for e in (ep["eid"], seed("next-eid"))]
    old, new = map(he.lid, requests)
    sigmas = [he.label_seed(seed(f"next/{r}"), new) for r in range(4)]
    s, b = he.lk_secret(new, sigmas)
    for rank, sa in enumerate(ep["seeds"]):
        data = he.reseal(sa, old, new, b)
        assert he.reseal_open(s, b, new, data) == he.label_seed(sa, old)
        assert he.reseal_open(s, b, new, data[:200] + bytes([data[200] ^ 1]) + data[201:]) is None
        out.append({"rank": rank, "seed_a": sa.hex(), "m": he.prf(sa, "reseal", old + new).hex(), "payload": data.hex(), "digest": he.message_digest("reseal", rank, data).hex(),
                    "opens_to": he.label_seed(sa, old).hex()})
    return {"requests": [x.hex() for x in requests], "old_lid": old.hex(), "new_lid": new.hex(), "new_sigmas": [x.hex() for x in sigmas], "new_b": blob(he.pack(b, 26)), "items": out}


def absent(sh, pk, job, inputs, out):
    """Inputs 0 and 2 of the job, and between them a path that has no `Contribution`. All cases give the same header."""
    first, good, last = (bytes.fromhex(x["row"]) for x in out["inputs"][:3])
    x = cbor.decode(good)
    less = {k: v for k, v in x.items() if k != "proof"}
    cases = [("no row", None), ("no bytes", b""), ("no CBOR", b"\xff"), ("CBOR, but no map", cbor.encode([1, 2])), ("another record", cbor.encode({"v": 1, "job": bytes(32), "seat": 2})),
             ("a byte after the end", good + b"\0"), ("not in its shortest form", good.replace(b"\x61v\x01", b"\x61v\x18\x01", 1)), ("another version", cbor.encode({**x, "v": 2})),
             ("a key that is not known", cbor.encode({**x, "x": 1})), ("a key is missing", cbor.encode(less)), ("a ctid of 31 bytes", cbor.encode({**x, "ctid": bytes(31)})),
             ("a predicate that is no CBOR", cbor.encode({**x, "pred": b"\xff"})), ("a predicate of a kind that is not known", cbor.encode({**x, "pred": cbor.encode({"v": 1, "kind": "one_hot"})}))]
    job = {**job, "inputs": {"list": [he.path_bytes(["vote", bytes([i])]) for i in range(3)]}, "circuit": [["sum", 0], ["input", 1, 1]], "outputs": [[0, [1, 3]], [1, [0]], ["each", [1]]]}
    row, steps, headers = cbor.encode(job), ["job", 8], set()
    ref = he.job_ref(SCOPE["topic"], steps, row)
    for what, r in cases:
        assert r is None or r != good
        mid = he.input_of(r, inputs[1].ct, True)
        assert mid.ctid == bytes(32) and not mid.ok, what
        header, _ = he.evaluate(job, ref, sh, [he.input_of(first, inputs[0].ct, True), mid, he.input_of(last, inputs[2].ct, True)])
        headers.add(cbor.encode(header))
    assert len(headers) == 1 and header["bits"] == b"\x05" and header["included"] == 2
    hb, = headers
    return {"topic": SCOPE["topic"], "path": he.path_bytes(steps).hex(), "job": row.hex(), "job_ref": ref.hex(), "rows": [first.hex(), None, last.hex()], "inputs_digest": header["inputsDigest"].hex(),
            "header": hb.hex(), "header_digest": he.header_digest(hb).hex(), "cases": [{"what": w, "row": None if r is None else r.hex()} for w, r in cases]}


def contents():
    """Names of content at the edges of its cutting. Byte i is i mod 251, or all are 0, so that pieces are equal."""
    k, out = he.CAS_CHUNK, []
    for size, step in ((0, 1), (1, 1), (k, 1), (k + 1, 1), (3 * k, 0), (64 * k, 0), (64 * k + 1, 1)):
        data = (bytes(range(251)) * (size // 251 + 1))[:size] if step else bytes(size)
        out.append({"len": size, "fill": "i mod 251" if step else "zero", "name": he.content_name(data)})
    return out


def turns():
    """Deals and passes over a committee of 7, one after the other: which ranks of each count, and whose turn it is after it."""
    t = he.Turns(he.Committee(7, 2))
    d = next(x for x in range(7) if len(t.com.dealt_by(x)) == 3)
    a, b, c = t.com.dealt_by(d)
    nxt = t.com.dealer(b, {d})
    own = t.com.dealt_by(nxt)[0]
    out = []

    def step(what, kind, seat, ranks, dealer=None, counts=None):
        ranks = sorted(ranks)
        try:
            got = t.passed(seat, dealer, ranks) if kind == "pass" else t.deal(seat, ranks) or ranks
        except he.Refused:
            got = []
        assert got == sorted(counts), (what, got, counts)
        out.append({"what": what, "kind": kind, "seat": seat, "ranks": ranks, "counts": got, "turns": t.now()} | ({"dealer": dealer} if kind == "pass" else {}))
    s = [x for x in range(7) if x not in (d, nxt)]
    first = t.now()
    step("all count", "pass", s[0], [a, b, c], d, [a, b, c])
    step("a late deal still counts", "deal", d, [a], counts=[a])
    step("one of them is dealt", "pass", s[1], [a, b, c], d, [b, c])
    step("one of them is not this dealer's turn yet", "pass", s[1], [b, own], nxt, [own])
    step("one of them is another dealer's; the third pass gives the turn on", "pass", s[2], [b, own], d, [b])
    step("none counts: dealt, and not its turn any more", "pass", s[3], [a, b], d, [])
    step("a deal counts whole or not at all", "deal", d, [b, c], counts=[])
    step("the turn is there now, and what was passed over was no post", "pass", s[1], [b], nxt, [b])
    step("the last of them", "pass", s[3], [a, b, c], d, [c])
    return {"n": 7, "turns": first, "steps": out}


def jobs():
    """Votes of different weights, of which the second is left out: a tally, a signed and a shifted value, and two coefficients of each input."""
    sh, pk, _, sigmas, head = threshold_key(SETS["B12"], 4, 1, 15)

    def choose(w, least=1): return {"kind": "choose", "k": 4, "w": w, "least": least, "most": 1}
    given = [([[1, 5000]], choose(5000), True), ([[2, 700]], choose(700), False), ([[3, 9000]], choose(9000), True), ([], choose(1000, 0), True)]
    p = he.plaintext_bytes(sh, from_sparse(sh.ps.n, [(1, 2)]))
    circuit = [["sum", 0], ["input", 1, 0], ["scale", 2, 1, -3], ["add", 3, 0, 2], ["pmul", 4, 1, p]]
    job, inputs, out = run_job(sh, pk, sigmas, given, circuit, [[0, [0, 1, 2, 3]], [3, [0, 1]], [4, [2]], ["each", [1, 3]]],
                               [[0, 5000, 0, 9000], [0, -10000], [10000], [5000, 0], [0, 0], [0, 9000], [0, 0]])
    refused = []
    for what, circuit, outputs, ok in (
            ("8 * 9000 can pass t", [["input", 0, 2], ["scale", 1, 0, 8]], [[1, [0]]], None), ("4 * 9000 can pass t/2, and may be negative", [["input", 0, 2], ["scale", 1, 0, -4]], [[1, [0]]], None),
            ("sum over no input that counted", [["sum", 0]], [[0, [0]]], False), ("a register that nothing was written to", [["sum", 0]], [[1, [0]]], None),
            ("an input that is not there", [["input", 0, 4]], [[0, [0]]], None), ("B12 has no mul", [["input", 0, 0], ["mul", 1, 0, 0]], [[1, [0]]], None),
            ("not at the decryption level", [["sum", 0], ["drop", 0, 0, 1]], [[0, [0]]], None),
            ("two faults: a bound, and a register that nothing was written to", [["input", 0, 2], ["scale", 1, 0, 8]], [[1, [0]], [2, [0]]], None)):
        bad = {**job, "circuit": circuit, "outputs": outputs}
        flags = [x.ok if ok is None else ok for x in inputs]
        try:
            he.evaluate(bad, bytes(32), sh, [he.Input(x.ctid, x.pred, x.ct, o) for x, o in zip(inputs, flags)])
            raise AssertionError(what)
        except he.Refused as e:
            assert isinstance(e, he.Bound) == ("can pass" in what), (what, e)
        refused.append({"what": what, "job": cbor.encode(bad).hex(), "ok": flags})
    # the same plaintext by the name of content: another job, the same outputs
    name = he.content_name(p)
    named = {**job, "circuit": job["circuit"][:-1] + [["pmul", 4, 1, name]]}
    assert he.plaintexts_named(named) == [name] and not he.plaintexts_named(job)
    (h1, _), (h2, _) = he.evaluate(job, bytes(32), sh, inputs), he.evaluate(named, bytes(32), sh, inputs, contents={name: p})
    assert h1 == h2
    steps = [["vote", 24], ["vote"], ["vote", 1, "x"], ["vote", "a"], ["votes", 1], ["vote", -1], [], ["vote", 1], [b"vote", 1], ["a", "vote", 1], ["vote", b"a"],
             ["cast/1/bob"], ["cast/1/al"], ["cast/1/"], ["cast/1"], ["cast/10/al"], [b"cast/1/al"], ["cast/1/al", 2], ["Cast/1/al"], [7], ["x", "cast/1/al"]]
    paths = [he.path_bytes(x) for x in steps]
    prefixes = []
    for first, begins, count in ((["vote"], None, 6), (["vote", 1], None, 1), (["none"], None, 0), ([], "cast/1/", 4), ([], b"cast/1/", 1), ([], "cast/1", 6), ([], "cast/2/", 0),
                                 (["vote"], "a", 1), (["vote"], b"a", 1), (["vote"], "ab", 0), (["x"], "cast/", 1)):
        q = {"prefix": he.path_bytes(first)} | ({} if begins is None else {"begins": begins})
        takes = he.under(q["prefix"], paths, begins)
        assert len(takes) == count, (first, begins, len(takes))
        prefixes.append({"inputs": cbor.encode(q).hex(), "takes": [x.hex() for x in takes]})
    for begins in ("", b"", 1):
        refuses(lambda: he.under(he.path_bytes([]), paths, begins))
    return {"key": head, **out, "refused": refused, "named": {"job": cbor.encode(named).hex(), "content": blob(p), "name": name}, "paths": [x.hex() for x in paths], "prefixes": prefixes, "absent": absent(sh, pk, job, inputs, out)}


def records():
    """The canonical bytes of each record. Values that other sections do not make are fixed hashes."""
    ep, d, com = epoch(), (lambda x: seed("record/" + x)), he.Committee(4, 1)
    commits = [he.seed_commit(ep["eid"], r, s) for r, s in enumerate(ep["seeds"])]
    dealt = com.dealt_by(1)
    box = []
    for j in range(4):
        shared = [r for r in dealt if j in com.subsets[r]]
        if j != 1 and shared:
            box.append([j, he.box_seal(ep["eid"], 1, j, ep["keys"][j][1], seed(f"coins/{j}"), [ep["seeds"][r] for r in shared])])
    nu = (1553412).to_bytes(16, "big")
    lk = {"v": 1, "lid": d("lid"), "c1": bytes(3328), "c0": bytes(832)}
    cas, lids = "cas:sha256-" + d("content").hex(), sorted([d("lid"), d("lid/2")])
    own = [[r, d(f"digest/{r}")] for r in com.ranks_of(1)]
    he_epoch = {"v": 1, "number": ep["number"], "eid": ep["eid"], "f": 1, "seats": [{"id": i, "ek": ek} for i, ek, _ in ep["keys"]], "startDay": 20454, "days": 30, "tailDays": 7,
                "beginsMs": 20450 * he.DAY_MS, "turnMs": 600_000}
    out = {
        "HeConfig": {"v": 1, "epochs": [he_epoch], "windows": [{"domain": "team", "windowMs": 60_000}, {"domain": "shop", "windowMs": 10_000}]},
        "HeEpoch": he_epoch,
        "HeDeal": {"v": 1, "epoch": 7, "seat": 1, "deal": 0, "commits": [[r, commits[r]] for r in dealt], "boxes": box},
        "HeCheck": {"v": 1, "epoch": 7, "seat": 2, "seen": he.seen(ep["eid"], [commits[r] for r in com.ranks_of(2)])},
        "HeComplain": {"v": 1, "epoch": 7, "seat": 2, "dealer": 1, "deal": 0},
        "HeOpen": {"v": 1, "epoch": 7, "dealer": 1, "deal": 0, "to": box[0][0], "coins": seed(f"coins/{box[0][0]}"), "box": box[0][1]},
        "HePass/ranks": {"v": 1, "epoch": 7, "seat": 0, "dealer": 1, "on": {"ranks": dealt}},      # seat 0 is in none of them, and may say so
        "HePass/box": {"v": 1, "epoch": 7, "seat": 3, "dealer": 1, "on": {"deal": 0, "to": box[0][0]}},
        "HeLack": {"v": 1, "epoch": 7, "seat": 2, "ranks": com.ranks_of(2)[:2]},
        "HeHand": {"v": 1, "epoch": 7, "seat": 3, "to": 2, "ranks": [0], "box": he.box_seal(ep["eid"], 3, 2, ep["keys"][2][1], seed("coins/hand"), [ep["seeds"][0]])},
        "KeyRequest": {"v": 1, "eid": ep["eid"], "set": "B13", "scope": SCOPE, "nonce": d("nonce"), "dmax": 1 << 24, "jobs": 9, "life": 30 * he.DAY_MS, "minContributions": 1},
        "LabelRequest/row": {"v": 1, "eid": ep["eid"], "scope": SCOPE, "label": b"a label", "cond": {"kind": "row", "topic": "team/votes", "path": he.path_bytes(["done", 1]), "digest": he.H("row", b"yes")}},
        "LabelRequest/final": {"v": 1, "eid": ep["eid"], "scope": SCOPE, "label": b"a", "cond": {"kind": "final", "domain": SCOPE["domain"], "at": 1798761600000}},
        "Contribution": {"v": 1, "ctx": d("ctx"), "ctid": d("ct"), "pred": he.pred_bytes(PREDICATES[0][0]), "cas": cas, "proof": cas},
        "Job/prefix": {"v": 1, "kid": d("kid"), "inputs": {"prefix": he.path_bytes(["vote"])}, "circuit": [["sum", 0], ["pmul", 1, 0, cas], ["scale", 1, 1, -3]], "outputs": [[1, [0, 1, 300]]]},
        "Job/list": {"v": 1, "kid": d("kid"), "inputs": {"list": [he.path_bytes(["vote", x]) for x in (b"a", b"b")]}, "circuit": [["input", 0, 0], ["input", 1, 1], ["mul", 2, 0, 1], ["drop", 65535, 2, 2]],
                     "outputs": [[65535, [7]], ["each", [0]]]},
        "Job/begins-text": {"v": 1, "kid": d("kid"), "inputs": {"prefix": he.path_bytes([]), "begins": "cast/1/"}, "circuit": [["sum", 0]], "outputs": [[0, [0]]]},
        "Job/begins-bytes": {"v": 1, "kid": d("kid"), "inputs": {"prefix": he.path_bytes(["bid"]), "begins": b"\xff\x00"}, "circuit": [["sum", 0]], "outputs": [[0, [0]]]},
        "Job/each": {"v": 1, "kid": d("kid"), "inputs": {"prefix": he.path_bytes(["bid"])}, "circuit": [], "outputs": [["each", [3, 4, 5]]]},
        "HeSeen": {"v": 1, "seat": 1, "kind": "job", "domain": "team", "topic": "team/votes", "path": he.path_bytes(["job", 7]), "row": d("row")},
        "HeSubsetMsg": {"v": 1, "kind": "lk-part", "ref": d("lid"), "seat": 1, "items": own, "content": cas},
        "HeConfirm": {"v": 1, "kind": "rkg1", "ref": d("kid"), "seat": 3, "digest": d("sum"), "content": cas},
        "HeDayRoot": {"v": 1, "epoch": 7, "seat": 3, "domain": SCOPE["domain"], "windowMs": 10_000, "day": 20454, "root": d("root")},
        "HeWant": {"v": 1, "domain": SCOPE["domain"], "windowMs": 10_000, "day": 20454, "window": 8639},
        "HeReveal": {"v": 1, "seat": 0, "labels": [[x, [[r, d(f"seed/{r}")] for r in com.ranks_of(0)]] for x in lids]},
        "HeUnseal": {"v": 1, "kems": [lk, {**lk, "lid": d("lid/2")}]},
        "HeHeader": {"v": 1, "job": d("job"), "seat": 2, "header": d("header"), "content": cas, "inputs": 9, "included": 8, "bits": b"\xfd\x01", "coefficients": 6},
        "HeRefuse": {"v": 1, "job": d("job"), "seat": 2},
        "HeShare": {"v": 1, "job": d("job"), "seat": 1, "header": d("header"), "items": own, "content": cas},
        "HeResult": {"v": 1, "job": d("job"), "seat": 2, "header": d("header"), "values": [[1, -2, 65535, -32768]]},
        "LkemCt": lk,
        "SealedPayload": {"v": 1, "day": 20454, "window": 2, "kem": lk, "body": d("body")},
        "WindowOpen": {"v": 1, "day": 20454, "window": 2, "seeds": [d(f"seed/{r}") for r in range(4)]},
        "JobHeader": {"v": 1, "job": d("job"), "kid": d("kid"), "inputs": 9, "included": 8, "inputsDigest": d("in"), "bits": b"\xfd\x01",
                      "outputs": [{"ctid": d("ct/0"), "nu": nu, "level": 4, "signed": 1, "J": [0, 5], "c0": he.residues_bytes([[1, 2], [3, 4], [5, 6], [7, 8]], he.B12.q)}]},
    }
    small = cbor.encode(out["HeComplain"])
    assert small[:16] == b"\xa5\x61v\x01\x64deal\x00\x64seat\x02"
    over, first = he.pack([he.L10.q[0]] + [0] * 1023, 26), com.ranks_of(0)

    def but(name, **change): return cbor.encode({k: v for k, v in {**out[name], **change}.items() if v != "gone"})
    bad = [("HeComplain", "a key that is not known", but("HeComplain", x=1)), ("HeComplain", "a key is missing", but("HeComplain", deal="gone")),
           ("HeComplain", "another version", but("HeComplain", v=2)), ("HeComplain", "a negative seat", but("HeComplain", seat=-1)), ("HeComplain", "seat 13", but("HeComplain", seat=13)),
           ("HeComplain", "an integer that is not in its shortest form", small[:9] + b"\x18\x00" + small[10:]), ("HeComplain", "keys out of order", small[:4] + small[10:16] + small[4:10] + small[16:]),
           ("HeComplain", "a byte after the end", small + b"\0"), ("HeCheck", "31 bytes", but("HeCheck", seen=bytes(31))),
           ("HeLack", "no ranks", but("HeLack", ranks=[])), ("HeLack", "ranks out of order", but("HeLack", ranks=[1, 0])), ("HeLack", "a rank twice", but("HeLack", ranks=[1, 1])),
           ("HePass", "no ranks", but("HePass/ranks", on={"ranks": []})), ("HePass", "ranks out of order", but("HePass/ranks", on={"ranks": [1, 0]})), ("HePass", "a rank twice", but("HePass/ranks", on={"ranks": [0, 0]})),
           ("HePass", "on nothing", but("HePass/ranks", on={})), ("HePass", "on nothing at all", but("HePass/ranks", on="gone")), ("HePass", "a deal and nobody it was to", but("HePass/box", on={"deal": 0})),
           ("HePass", "ranks and a box", but("HePass/box", on={"ranks": dealt, "deal": 0, "to": 2})), ("HePass", "dealer 13", but("HePass/ranks", dealer=13)), ("HePass", "a box to seat 13", but("HePass/box", on={"deal": 0, "to": 13})),
           ("HeDayRoot", "no windowMs", but("HeDayRoot", windowMs="gone")), ("HeWant", "no windowMs", but("HeWant", windowMs="gone")), ("HeWant", "a window that the day does not have", but("HeWant", window=8640)),
           ("HeConfig", "a domain twice", but("HeConfig", windows=[{"domain": "team", "windowMs": 60_000}] * 2)),
           ("HeEpoch", "the ceremony would begin after the start day", but("HeEpoch", beginsMs=20454 * he.DAY_MS + 1)), ("HeEpoch", "a turn below a minute", but("HeEpoch", turnMs=59_999)),
           ("HeEpoch", "no days", but("HeEpoch", days=0)),
           ("KeyRequest", "no budget", but("KeyRequest", dmax=0)), ("KeyRequest", "more than 2^24", but("KeyRequest", dmax=(1 << 24) + 1)), ("KeyRequest", "more than 30 days", but("KeyRequest", life=30 * he.DAY_MS + 1)),
           ("KeyRequest", "L10 is no set of a computation key", but("KeyRequest", set="L10")), ("LabelRequest", "an empty label", but("LabelRequest/row", label=b"")), ("LabelRequest", "65 bytes of label", but("LabelRequest/row", label=bytes(65))),
           ("Job", "J with a repeat", but("Job/list", outputs=[[2, [7, 7]]])), ("Job", "begins is empty text", but("Job/begins-text", inputs={"prefix": he.path_bytes([]), "begins": ""})),
           ("Job", "begins is an empty byte string", but("Job/begins-text", inputs={"prefix": he.path_bytes([]), "begins": b""})), ("Job", "begins is a number", but("Job/begins-text", inputs={"prefix": he.path_bytes([]), "begins": 1})),
           ("Job", "begins with a list", but("Job/list", inputs={"list": [he.path_bytes(["a"])], "begins": "a"})), ("Job", "begins without a prefix", but("Job/begins-text", inputs={"begins": "a"})),
           ("Job", "J is empty", but("Job/list", outputs=[[2, []]])), ("Job", "no output", but("Job/list", outputs=[])),
           ("Job", "register 65,536", but("Job/list", outputs=[[65536, [7]]])), ("Job", "an operation that is not known", but("Job/list", circuit=[["out", 0]])),
           ("HeSubsetMsg", "a kind that is not known", but("HeSubsetMsg", kind="lk")), ("HeSubsetMsg", "no items", but("HeSubsetMsg", items=[])), ("HeSubsetMsg", "a content that is no name", but("HeSubsetMsg", content="cas:sha256-00")),
           ("HeConfirm", "a kind that is not confirmed", but("HeConfirm", kind="rkg2")), ("HeReveal", "labels out of order", but("HeReveal", labels=[[x, [[first[0], d("seed/0")]]] for x in reversed(lids)])),
           ("HeReveal", "no labels", but("HeReveal", labels=[])), ("HeUnseal", "nine at once", but("HeUnseal", kems=[lk] * 9)), ("HeHeader", "a bit beyond the last input", but("HeHeader", bits=b"\xfd\x03")),
           ("HeHeader", "a byte of bits too few", but("HeHeader", bits=b"\xff")), ("HeRefuse", "a reason", but("HeRefuse", why="bound")), ("HeResult", "a value of 2^16", but("HeResult", values=[[65536]])),
           ("LkemCt", "a value of c1 is q", but("LkemCt", c1=over)), ("LkemCt", "c0 is a byte short", but("LkemCt", c0=bytes(831))),
           ("SecretKey", "31 bytes of seed", cbor.encode({"v": 1, "set": "B12", "t": 65536, "seed": bytes(31)}))]
    choose, curve, square = PREDICATES[2][0], PREDICATES[5][0], {"kind": "square", "bits": 8, "limbs": 2}
    for what, pred in (("a kind that is not known", {"kind": "one_hot"}), ("a weight that is no coefficient", {**choose, "w": 32768}), ("a weight of 0", {**choose, "w": 0}), ("least above most", {**choose, "least": 2}),
                       ("most above k", {**choose, "most": 5}), ("nothing may be chosen", {**choose, "least": 0, "most": 0}), ("lo above hi", {"kind": "range", "lo": 2, "hi": 1, "count": 1}), ("no coefficient", {"kind": "range", "lo": 0, "hi": 1, "count": 0}),
                       ("hi is no coefficient", {"kind": "range", "lo": 0, "hi": 32768, "count": 1}), ("scale 0", {**curve, "scale": 0}), ("more than 32 bits", {**curve, "limbs": 9, "bits": 4}), ("16 bits a limb", {**curve, "bits": 16}),
                       ("limbs of 16 bits", {**square, "bits": 16, "limbs": 1}), ("more limbs than bits", {**square, "bits": 2, "limbs": 3}), ("32 bits", {**square, "bits": 32, "limbs": 4})):
        refuses(lambda: he.message_of(pred, 4096))
        bad.append(("Predicate", what, he.pred_bytes(pred)))
    return {"good": {k: cbor.encode(v).hex() for k, v in out.items()}, "refused": [{"record": r, "why": w, "bytes": b.hex()} for r, w, b in bad]}


SECTIONS = {"params": params, "hash": hashes, "samplers": samplers, "ntt": ntts, "pack": packing, "committee": committees, "content": contents, "turns": turns, "ceremony": ceremony, "box": boxes,
            "windows": windows, "lkem": lkem, "bounds": bounds, "deltas": deltas, "b12_n4": b12, "b12_n7": lambda: b12(7, 2), "b13_n4": b13, "single": single, "matching": matching,
            "predicates": predicates, "seal": seal, "reseal": reseals, "job": jobs, "records": records}


def use_toys():
    SETS.update(B12=he.toy(he.B12, 16), B13=he.toy(he.B13, 16))


def main():
    global FULL
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    ap.add_argument("--toy", action="store_true")
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    FULL = a.full
    if a.toy:
        use_toys()
    out = {"format": "chronolog-he-vectors/8", "toy": a.toy}
    for name in a.only.split(",") if a.only else SECTIONS:
        t = time.time()
        out[name] = SECTIONS[name]()
        print(f"{name}: {time.time() - t:.1f} s", file=sys.stderr)
    text = json.dumps(out, indent=1, sort_keys=True) + "\n"
    if a.out or not (a.only or a.toy or a.full):
        Path(a.out or Path(__file__).with_name("vectors.json")).write_text(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
