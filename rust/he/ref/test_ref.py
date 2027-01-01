"""Self-tests of the reference.

  python3 test_ref.py            the quick half: primitives, rules and attacks, B12 and B13 over toy rings
  python3 test_ref.py --all      also the real rings: makes vectors.json anew (each ciphertext in it is
                                 decrypted and its noise measured on the way) and compares it with the file
"""
import json
import math
import random
import sys
import time
import unittest
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import b3
import cbor
import he
import mlkem
import vectors

HERE = Path(__file__).parent
ALL = "--all" in sys.argv
T = he.T16

# @noble/post-quantum 0.7.1, ml_kem768 with given seed and coins; digests are SHA-256; "rejected" has bit 0 of byte 5 of the ciphertext turned
NOBLE = [
    {"seed": bytes(range(64)), "coins": bytes(255 - i for i in range(32)),
     "ek": "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9", "dk": "dac268bde6a8dd238e9887117d6b664e7a7a9350ad6b7c08a948e504809572a5",
     "ct": "090f7fa36cc47927b54f906d60ae5adb6b1b6a033b566ec9cb866edba8dfc9a1", "ss": "f2c2678a3be8ba85e9053a0eaffc557661d15f2742caaf272cd93770062b53ca",
     "rejected": "380e7f97a238ddfe81d86a6d53e494d64327d2acf11f5c9ff100e1d2a001d541"},
    {"seed": bytes((i * 7 + 3) & 255 for i in range(64)), "coins": bytes(255 - 2 * i for i in range(32)),
     "ek": "206c5fecc20b8f890f6954a9f5cfbfa83bb649cd97efa8df5688f0fd8c8f8b5f", "dk": "a9a9f7133cd517143948172a3c52f2d385de350711850c7f12f30a7bfe1169e7",
     "ct": "9e4fa7c1caebcd146448f0f466409d71c06a05d0073de650a497247915e188f0", "ss": "38566fafd212f6187fb4f98e010408d3ae7a930a6ed2d32c73ae3730009bf6fa",
     "rejected": "4de380147dd94bda4c4135a82054be26ceaec0a5ccee03342677c51dfdf880d0"}]


class Primitives(unittest.TestCase):
    def test_blake3_official_vectors(self):
        v = json.loads((HERE / "blake3_test_vectors.json").read_text())
        self.assertGreater(len(v["cases"]), 30)
        for c in v["cases"]:
            data, n = bytes(i % 251 for i in range(c["input_len"])), len(c["hash"]) // 2
            self.assertEqual(b3.blake3(data, None, n).hex(), c["hash"])
            self.assertEqual(b3.blake3(data, v["key"].encode(), n).hex(), c["keyed_hash"])

    def test_xof_in_pieces(self):
        x = b3.Xof(b"abc")
        self.assertEqual(b"".join(x.read(n) for n in (1, 62, 3, 0, 64, 200, 7)), b3.blake3(b"abc", None, 337))

    def test_mlkem_against_noble(self):
        for k in NOBLE:
            ek, dk = mlkem.keygen(k["seed"])
            ct, ss = mlkem.encaps(ek, k["coins"])
            bad = bytes([*ct[:5], ct[5] ^ 1, *ct[6:]])
            self.assertEqual([sha256(x).hexdigest() for x in (ek, dk, ct)] + [ss.hex()], [k["ek"], k["dk"], k["ct"], k["ss"]])
            self.assertEqual((mlkem.decaps(dk, ct), mlkem.decaps(dk, bad).hex()), (ss, k["rejected"]))

    def test_cbor(self):
        v = {"v": 1, "aa": [0, 23, 24, 255, 256, 65536, 1 << 32, -1, -25], "b": None, "c": {"x": b"\0", "y": True}}
        b = cbor.encode(v)
        self.assertEqual(cbor.decode(b), v)
        self.assertEqual(cbor.encode({"bb": 1, "c": 2, "a": 3}).hex(), "a361610361630262626201")
        for bad in (b + b"\0", b[:-1], b"\x18\x01", b"\xa2\x61b\x01\x61a\x01", b"\xa2\x61a\x01\x61a\x01", b"\x9f\xff", b"\xc2\x41\x01", b"\xf9\0\0"):
            with self.assertRaises(ValueError):
                cbor.decode(bad)


class Rings(unittest.TestCase):
    def test_parameters(self):
        for p in he.SETS.values():
            self.assertEqual(he._caps(p.n), (p.l_s, p.l_e))
            self.assertEqual(tuple(he.psi_by_search(p.n, q) for q in p.qp), he.PSI[p.name])
            for q in p.qp:
                self.assertEqual(he.find_psi(p.n, q), he.psi_by_search(p.n, q))
                self.assertEqual(q % (2 * p.n), 1)
                self.assertTrue(p is he.L10 or q % T == 1)
                self.assertTrue(all(pow(a, q - 1, q) == 1 for a in (2, 3, 5, 7)) and all(q % d for d in range(3, 46400, 2)))

    def test_ntt_is_the_sum_of_the_text(self):
        for n in (16, 128):
            for q in (he.L10.q[0] if n <= 1024 else 0, *he.B12.q, *he.B13.qp):
                r = random.Random(q)
                a, b = ([r.randrange(q) for _ in range(n)] for _ in range(2))
                self.assertEqual(he.ntt(a, q), he.ntt_slow(a, q))
                self.assertEqual(he.intt(he.ntt(a, q), q), a)
                self.assertEqual(he.intt([x * y % q for x, y in zip(he.ntt(a, q), he.ntt(b, q))], q), he.schoolbook(a, b, q))

    def test_samplers(self):
        k = bytes(32)
        t, c = he.ternary(8192, he.prfx(k, "sk-s")), he.cbd21(8192, he.prfx(k, "sk-e"))
        self.assertEqual(set(t), {-1, 0, 1})
        self.assertLessEqual(he.norm_inf(c), 21)
        self.assertLess(abs(sum(x * x for x in c) / 8192 - 10.5), 1)

        class Bytes:                                     # the rule on chosen bytes: 243 and above are passed over
            def __init__(self, b): self.b = b
            def read(self, n): out, self.b = self.b[:n], self.b[n:]; return out
        self.assertEqual(he.ternary(7, Bytes(bytes([243, 242, 255, 5]))), [1, 1, 1, 1, 1, 1, 0])
        self.assertEqual(he.cbd21(3, Bytes(bytes.fromhex("ffff1f000000" "0000e0ffff03" "0000000000fc"))), [21, -21, 0])
        self.assertEqual([he.smudge(7, Bytes(bytes([x]))) for x in (0, 255)] + [he.smudge(8, Bytes(b"\xff\xff"))], [-128, 127, 255])
        drawn = []
        he.capped(lambda x: drawn.append(1) or he.ternary(64, x), 36, k, "sk-s")
        self.assertGreaterEqual(len(drawn), 1)

    def test_packing_refuses(self):
        b = he.pack([1, 2, 3, 4, 5, 6, 7, 8], 26)
        self.assertEqual(he.unpack(b, 26, 8, he.L10.q[0]), [1, 2, 3, 4, 5, 6, 7, 8])
        for bad, count in ((b[:-1], 8), (b + b"\0", 8), (b"\xff" * 26, 8)):
            with self.assertRaises(he.Refused):
                he.unpack(bad, 26, count, he.L10.q[0])

    def test_subsets(self):
        for n, f in ((4, 1), (7, 2), (10, 3), (13, 4)):
            c = he.Committee(n, f)
            sets = [set(a) for a in c.subsets]
            self.assertTrue(all(len(a) == 2 * f + 1 and c.dealer(r) in a for r, a in enumerate(sets)))
            self.assertGreaterEqual(min(len(a & b) for a in sets[:30] for b in sets), f + 1)
            self.assertEqual({len(c.ranks_of(i)) for i in range(n)}, {c.s * (2 * f + 1) // n})

    def test_ids_keep_apart(self):
        log, digest = bytes(32), b"d" * 32
        e1, e2 = (he.eid(he.domain_id(log, x), 1, digest) for x in ("he", "team/he"))
        day = he.DAY_MS // 3_600_000
        ids = [he.window_lid(e, he.domain_id(log, "shop"), ms, 9, 0) for e in (e1, e2) for ms in (3_600_000, 1_800_000)]
        ids += [he.window_lid(e1, he.domain_id(log, "shop"), 3_600_000, 9, i) for i in range(1, day)]
        self.assertEqual(len(set(ids)), len(ids))


class Bounds(unittest.TestCase):
    """§8.4 on ciphertexts made by hand so that plaintext and noise stand at their limits."""

    def setUp(self):
        self.r = random.Random(1)
        self.ps, self.ps3 = he.toy(he.B12, 16), he.toy(he.B13, 16)

    def craft(self, sh, s, m, v, nu):
        """(m + t v - c1 s, c1) decrypts to m with noise v."""
        ps = sh.ps
        c1 = [[self.r.randrange(q) for _ in range(ps.n)] for q in ps.q]
        cs = he.r_mul(c1, he.rns_ntt(s, ps.q), ps.q)
        return he.Ciphertext(sh, bytes(32), len(ps.q), nu, he.r_sub(he.rns_ntt([x + sh.t * y for x, y in zip(m, v)], ps.q), cs, ps.q), c1)

    def check(self, ct, s, want):
        values, noise = he.decrypt(ct, s)
        self.assertEqual(values, [he.centered(x, ct.sh.t) for x in want])
        self.assertLessEqual(noise, ct.nu)
        return noise

    def extremes(self, n, nu):
        for a in (-(T // 2), T // 2 - 1):
            for b in (-nu, nu):
                yield [a] * n, [b] * n
        for _ in range(6):
            yield [self.r.choice((-(T // 2), T // 2 - 1)) for _ in range(n)], [self.r.choice((-nu, nu)) for _ in range(n)]

    def test_linear_rules_at_their_edges(self):
        sh, n = he.Shape(self.ps, T, 4), 16
        s = [self.r.choice((-4, 4)) for _ in range(n)]
        worst = 0
        for m1, v1 in self.extremes(n, 1000):
            a = self.craft(sh, s, m1, v1, 1000)
            for m2, v2 in self.extremes(n, 77):
                b = self.craft(sh, s, m2, v2, 77)
                worst = max(worst, self.check(he.add(a, b), s, [x + y for x, y in zip(m1, m2)]), self.check(he.sub(a, b), s, [x - y for x, y in zip(m1, m2)]))
                self.check(he.add_plain(a, m2), s, [x + y for x, y in zip(m1, m2)])
                self.check(he.mul_plain(a, m2), s, he.schoolbook(m1, m2))
            self.check(he.neg(a), s, [-x for x in m1])
            for k in (0, 1, -1, 2, 32767, -32768):
                self.check(he.mul_scalar(a, k), s, [k * x for x in m1])
        self.assertEqual(worst, 1000 + 77 + 1)           # the bound of add is reached

    def test_neg_at_its_edge(self):
        """-(-2^15) = 2^15 = -2^15 + t, so the noise of -x is nu + 1 where x = -2^15 and v = -nu."""
        sh, s = he.Shape(self.ps, T, 1), [1] * 16
        a = self.craft(sh, s, [-(T // 2)] * 16, [-1000] * 16, 1000)
        self.assertEqual((he.decrypt(he.neg(a), s)[1], he.neg(a).nu), (1001, 1001))

    def test_mod_switch(self):
        for ps in (self.ps, self.ps3):
            sh = he.Shape(ps, T, 4)
            s = [self.r.choice((-4, 4)) for _ in range(16)]
            for m, v in self.extremes(16, 1 << 40):
                a = self.craft(sh, s, m, v, 1 << 40)
                self.check(he.mod_switch(a, 1), s, m)
                self.check(he.mod_switch(a, 2), s, m)
        other = self.craft(he.Shape(self.ps3, 1 << 24, 1), [1] * 16, [1] * 16, [0] * 16, 1)
        for f in (lambda: he.mod_switch(other), lambda: he.mul(other, other, None)):
            with self.assertRaises(he.Refused):
                f()

    def test_the_one_rounding(self):
        for m in (*he.B12.q, *he.B13.qp):
            for x in (0, 1, m - 1, m // 2, m // 2 + 1, 1 << 15, m - (1 << 15)):
                d = he.delta(x, m)
                self.assertEqual((d % T, (d - x) % m), (0, 0))
                self.assertLessEqual(abs(d), (T + 1) * m // 2)
            self.assertGreater(abs(he.delta(m - (1 << 15), m)), T * m // 2)   # why rho reckons with t + 1

    def test_refusals(self):
        sh = he.Shape(self.ps, T, 4, he.kappa(16))
        big = he.product(self.ps.q)
        top = (big - T) // (2 * T)
        self.assertTrue(he.fits(sh, top, 4) and not he.fits(sh, top + 1, 4))
        a = self.craft(sh, [1] * 16, [0] * 16, [0] * 16, top)
        with self.assertRaises(he.Refused):
            he.add_plain(a, [0] * 16)
        most, b = he.nu_max(sh)
        self.assertTrue(b == sh.kappa + most.bit_length() and 2 * T * (most + 4 * (1 << b)) + T < big)
        self.assertFalse(2 * T * (most + 1 + 4 * (1 << sh.kappa + (most + 1).bit_length())) + T < big)
        with self.assertRaises(he.Refused):
            he.share(he.Ciphertext(sh, bytes(32), 4, most + 1, a.c0, a.c1), bytes(32), [0])

    def test_tables_of_the_text(self):
        def size(ps, s, k): return he.Shape(ps, T, s, k)
        for dmax, row in ((16, (3715746, 176950, 3870, 162)), (64, (928936, 44237, 967, 40)), (256, (232234, 11059, 241, 10)), (1024, (58058, 2764, 60, 2)), (4096, (14514, 691, 15, 0))):
            shapes = [size(he.B12, s, he.kappa(dmax)) for s in (4, 21, 120, 715)]
            self.assertEqual(tuple(he.nu_max(x)[0] // (he.nu_fresh(x) + 1) for x in shapes), row)
        for k, row in ((44, (429153, 3879, 27)), (47, (None, None, 1)), (48, (26752, 229, 0)), (50, (6632, 46, 0))):
            for s, count in zip((4, 21, 120), row):
                sh = size(he.B13, s, k)
                v = he.nu_relin(sh, he.nu_tensor(sh, he.nu_fresh(sh), he.nu_fresh(sh)), 5)

                def ok(c):
                    x = he.nu_mod_switch(sh, he.nu_mod_switch(sh, c * v + c - 1, 5), 4)
                    return x <= he.nu_max(sh)[0]
                self.assertTrue(count is None or (not count or ok(count)) and not ok(count + 1))
        for s, count in ((21, 1382), (120, 30)):         # §13.4
            sh = size(he.B12, s, he.kappa(1626))
            self.assertEqual(he.nu_max(sh)[0] // (he.nu_fresh(sh) + 1), count)

    def test_a_saturated_bound_is_refused(self):
        sh = he.Shape(he.B13, T, 4)
        self.assertTrue(2 * T * he.U128 + T < he.product(he.B13.q))           # the modulus alone would let it pass
        self.assertFalse(he.fits(sh, he.U128, 5))
        self.assertTrue(he.fits(sh, he.U128 - 1, 5))

    def test_random_circuits(self):
        ps = self.ps3
        sigmas = [bytes([i]) * 32 for i in range(4)]
        sh, k = he.Shape(ps, T, 4, 44), b"k" * 32
        pk = he.bgv_public(sh, k, [he.bgv_part(sh, k, x) for x in sigmas])
        s = [sum(c) for c in zip(*(he.subset_secret(ps, x)[0] for x in sigmas))]
        one = [he.rkg_round1(sh, k, x) for x in sigmas]
        total = he.rkg_sum(one, ps.qp)
        rlk = he.rkg_finish(sh, total, [he.rkg_round2(sh, x, total) for x in sigmas])
        vectors.check_rlk(sh, s, rlk)
        done = refused = 0
        for i in range(60):
            regs = []
            for j in range(3):
                m = [self.r.choice((-(T // 2), T // 2 - 1, self.r.randrange(-(T // 2), T // 2))) for _ in range(ps.n)]
                regs.append((he.encrypt(pk, m, he.prf(k, "enc-u", bytes([i, j]))), m))
            for _ in range(8):
                (a, x), (b, y) = self.r.choice(regs), self.r.choice(regs)
                op, c = self.r.choice(("add", "sub", "plain", "scalar", "pmul", "mul", "drop")), self.r.randrange(-(1 << 15), (1 << 15) + 1)
                try:
                    if op == "add": out = he.add(a, b), [u + v for u, v in zip(x, y)]
                    elif op == "sub": out = he.sub(a, b), [u - v for u, v in zip(x, y)]
                    elif op == "plain": out = he.add_plain(a, y), [u + v for u, v in zip(x, y)]
                    elif op == "scalar": out = he.mul_scalar(a, c), [c * u for u in x]
                    elif op == "pmul": out = he.mul_plain(a, y), he.schoolbook(x, y)
                    elif op == "mul": out = he.mul(a, b, rlk), he.schoolbook(x, y)
                    else: out = he.mod_switch(a), x
                except he.Refused:
                    refused += 1
                    continue
                self.check(out[0], s, out[1])
                done += 1
                regs.append((out[0], [he.centered(v, T) for v in out[1]]))
        self.assertGreater(done, 250)
        self.assertGreater(refused, 10)


class Attacks(unittest.TestCase):
    def test_a_rogue_part_never_counts(self):
        """A part that makes the sum a key of its maker opens the window at once, so it must not be taken: f roots stand behind it."""
        com, label, q = he.Committee(4, 1), b"w" * 32, he.L10.q[0]
        parts = [he.lk_part(label, bytes([9, r]) * 16) for r in range(4)]
        s, b = he.lk_secret(label, [b"evil" * 8])
        rogue = [(x - sum(c)) % q for x, c in zip(b, zip(*parts[:3]))]        # in place of rank 3: seats 0, 1, 2, of whom 2 is corrupt
        public = he.lk_sum([*parts[:3], rogue])
        c1, c0, k = he.lk_encaps(public, label, b"m" * 32)
        self.assertEqual(he.lk_decaps(s, b, label, c1, c0), k)                # what an author without the check would give away

        def packed(seat, r): return he.pack(rogue if seat == 2 and r == 3 else parts[r], 26)
        trees = {i: he.day_leaves(com, i, 1, lambda r, w: packed(i, r)) for i in range(4)}
        roots = {i: he.merkle_root(x) for i, x in trees.items()}
        proofs = {i: he.merkle_proof(trees[i], he.leaf_place(com, i, 1, 3, 0)) for i in com.subsets[3]}
        self.assertFalse(he.part_counts(com, 1, 3, 0, he.pack(rogue, 26), roots, proofs))
        self.assertTrue(he.part_counts(com, 1, 3, 0, he.pack(parts[3], 26), roots, proofs))
        del roots[0]                                                          # an absent seat stops nothing: rank 2 has two members left
        proofs = {i: he.merkle_proof(trees[i], he.leaf_place(com, i, 1, 2, 0)) for i in com.subsets[2]}
        self.assertTrue(he.part_counts(com, 1, 2, 0, he.pack(parts[2], 26), roots, proofs))

    def test_message_bounds_over_the_integers(self):
        """§16.2: what the table of §8.4 says holds of the true integers, which grow without a modulus here."""
        r, n, seen = random.Random(3), 8, [0, 0]
        for _ in range(400):
            regs = []
            for _ in range(3):
                size, most, signed = r.randint(0, n), r.randint(0, 9), r.random() < 0.4
                regs.append(([r.randint(-most if signed else 0, most) if i < size else 0 for i in range(n)], he.Message(most, signed, size)))
            for _ in range(5):
                (x, a), (y, b), k = r.choice(regs), r.choice(regs), r.randint(-4, 4)
                v, m = r.choice((lambda: ([i + j for i, j in zip(x, y)], a.add(b)), lambda: ([i - j for i, j in zip(x, y)], a.sub(b)), lambda: ([k * i for i in x], a.scale(k)),
                                 lambda: (he.schoolbook(x, y), a.mul(b, n)), lambda: (he.schoolbook(x, y), a.pmul(y))))()
                self.assertLessEqual(he.norm_inf(v), m.most)
                self.assertFalse(any(v[m.len:]))
                self.assertTrue(m.signed or min(v) >= 0)
                seen[m.signed] += 1
                regs.append((v, m))
        self.assertGreater(min(seen), 100)

    def test_a_product_that_goes_around_is_signed(self):
        ps = he.toy(he.B12, 16)
        sh, k, sigma = he.Shape(ps, T, 1, 40), b"k" * 32, b"s" * 32
        pk = he.bgv_public(sh, k, [he.bgv_part(sh, k, sigma)])
        m, p = [0] * 15 + [1], [0, 1] + [0] * 14
        x = he.message_of({"kind": "range", "lo": 0, "hi": 1, "count": 16}, 16).pmul(p)
        ct = he.mul_plain(he.encrypt(pk, m, b"e" * 32), p)
        self.assertEqual((x.most, x.signed), (1, True))
        self.assertEqual(he.combine(ct, [0], [he.share(ct, sigma, [0])], x.signed), [-1])
        self.assertFalse(he.message_of({"kind": "range", "lo": 0, "hi": 1, "count": 15}, 16).pmul(p).signed)

    def test_one_bad_input_in_a_job_that_names_each(self):
        ps = he.toy(he.B12, 16)
        sh, k, sigma = he.Shape(ps, T, 1, 44), b"k" * 32, b"s" * 32
        pk, pred = he.bgv_public(sh, k, [he.bgv_part(sh, k, sigma)]), {"kind": "range", "lo": 0, "hi": 99, "count": 1}
        cts = [he.encrypt(pk, [x] + [0] * 15, bytes([x]) * 32) for x in (11, 22, 33)]
        job = {"v": 1, "kid": k, "inputs": {"prefix": he.path_bytes(["bid"])}, "circuit": [], "outputs": [["each", [0]]]}

        def run(flags):
            header, outs = he.evaluate(job, bytes(32), sh, [he.Input(c.ctid(), pred, c, ok) for c, ok in zip(cts, flags)])
            return header, [he.combine(ct, js, [he.share(ct, sigma, js)], signed)[0] for ct, js, signed in outs]
        (h1, v1), (h2, v2) = run((True, True, True)), run((True, False, True))
        self.assertEqual((v1, v2, h1["bits"], h2["bits"], h2["included"]), ([11, 22, 33], [11, 0, 33], b"\x07", b"\x05", 2))
        self.assertEqual((h1["outputs"][0], h1["outputs"][2], h1["inputsDigest"]), (h2["outputs"][0], h2["outputs"][2], h2["inputsDigest"]))

    def test_a_row_that_is_no_contribution(self):
        """Left out with 32 zero bytes. One whose proof or content fails keeps the ctid of its row."""
        sh = he.Shape(he.toy(he.B12, 16), T, 1, 44)
        pk = he.bgv_public(sh, b"k" * 32, [he.bgv_part(sh, b"k" * 32, b"s" * 32)])
        ct, other = (he.encrypt(pk, [x] + [0] * 15, bytes([x]) * 32) for x in (7, 8))

        def row(count): return vectors.contribution(ct, {"kind": "range", "lo": 0, "hi": 9, "count": count}, "x")
        self.assertTrue(he.input_of(row(1), ct, True).ok)
        for x in (he.input_of(row(1), ct, False), he.input_of(row(1), other, True), he.input_of(row(9000), ct, False)):
            self.assertEqual((x.ctid, x.ok), (ct.ctid(), False))
        for r in (None, b"", row(0), row(1)[:-1]):
            self.assertEqual(he.input_of(r, ct, True), he.Input(bytes(32), None, None, False))

    def test_a_plaintext_by_name(self):
        """Who lacks the content waits; it is no refusal. Content that is no plaintext of this key is one."""
        sh = he.Shape(he.toy(he.B12, 16), T, 1, 44)
        k, sigma = b"k" * 32, b"s" * 32
        pk, pred = he.bgv_public(sh, k, [he.bgv_part(sh, k, sigma)]), {"kind": "range", "lo": 0, "hi": 99, "count": 1}
        ct = he.encrypt(pk, [7] + [0] * 15, b"e" * 32)
        good, other = he.plaintext_bytes(sh, [3] + [0] * 15), he.plaintext_bytes(he.Shape(sh.ps, 1 << 24), [3] + [0] * 15)

        def run(name, contents):
            job = {"v": 1, "kid": k, "inputs": {"prefix": he.path_bytes(["bid"])}, "circuit": [["input", 0, 0], ["pmul", 0, 0, name]], "outputs": [[0, [0]]]}
            (c, js, signed), = he.evaluate(job, bytes(32), sh, [he.Input(ct.ctid(), pred, ct, True)], contents=contents)[1]
            return he.combine(c, js, [he.share(c, sigma, js)], signed)
        name = lambda b: he.content_name(b)
        self.assertEqual(run(name(good), {name(good): good}), [21])
        for contents in ({}, {name(good): other}):
            self.assertRaises(he.Lacks, run, name(good), contents)
        for b in (other, b"\x01", b"\xa0", good + b"\0"):
            self.assertRaises(ValueError, run, name(b), {name(b): b})

    def test_a_prefix_compares_steps(self):
        """[1] and [1, 2] do not share their first byte, and "1" is another step than 1."""
        paths = [he.path_bytes(x) for x in ([1, 2], [1], [1, 2, 3], ["1", 2], [12], [1, "a"])]
        self.assertFalse(paths[0].startswith(paths[1]))
        self.assertEqual(he.under(paths[1], paths), sorted([paths[0], paths[2], paths[5]]))

    def test_one_seed_for_two_t(self):
        """§8.9. With sigma = seed, as it was, the difference of two keys is (t - t') e. With t in sigma it is nothing."""
        ps, seed, t2 = he.toy(he.B12, 16), b"s" * 32, 1 << 24
        k = he.prf(seed, "kid")
        b1, b2 = (he.bgv_part(he.Shape(ps, t), k, seed) for t in (T, t2))
        values, d = he.open_coeffs(ps.q, 1, he.inv(he.r_sub(b1, b2, ps.q), ps.q))[1], T - t2
        self.assertEqual([v // d for v in values], he.subset_secret(ps, seed)[1])
        (s1, p1), (s2, p2), (s3, p3) = (he.single_keygen(x, t, seed) for x, t in ((ps, T), (ps, t2), (he.toy(he.B13, 16), T)))
        self.assertEqual(len({p1.kid, p2.kid, p3.kid}), 3)
        self.assertEqual(len({tuple(s1), tuple(s2), tuple(s3)}), 3)
        self.assertNotIn([(a - b) % q for a, b, q in zip(p1.b[0], p2.b[0], ps.q)], [he.ntt([d * e for e in he.subset_secret(ps, seed)[1]], ps.q[0])])

    def test_noise_does_not_show_a_made_up_answer(self):
        """§8.9: (0, 1) decrypts to s itself with noise 0. So the check of the noise passes it."""
        ps = he.toy(he.B12, 16)
        s, pk = he.single_keygen(ps, T, b"s" * 32)
        zero, one = [[0] * 16 for _ in ps.q], [he.ntt([1] + [0] * 15, q) for q in ps.q]
        self.assertEqual(he.decrypt(he.Ciphertext(pk.sh, pk.kid, 4, 0, zero, one), s), (s, 0))

    def test_crafted_key_recovery_of_the_text(self):
        """§2.3: (0, 1) added to a tally puts s into the plaintext."""
        ps = he.toy(he.B12, 16)
        s, pk = he.single_keygen(ps, T, b"s" * 32)
        ct = he.encrypt(pk, [5] * 16, b"e" * 32)
        bad = he.Ciphertext(pk.sh, pk.kid, 4, 0, [[0] * 16 for _ in ps.q], [he.ntt([1] + [0] * 15, q) for q in ps.q])
        self.assertEqual([x - 5 for x in he.decrypt(he.add(ct, bad), s)[0]], s)


class Matching(unittest.TestCase):
    """§10.4, over rings of 16: four blocks of four, int4."""

    def setUp(self):
        self.r, self.ps = random.Random(4), he.toy(he.B12, 16)
        self.shape = he.MatchShape(T, 4, 4, 7, 7, self.ps)
        self.s, self.pk = he.single_keygen(self.ps, T, b"s" * 32)
        self.q, self.items = ([self.r.randint(-7, 7) for _ in range(n)] for n in (4, 16))
        self.ct, self.query = he.match_query(self.pk, self.q, 4, 7, b"e" * 32)

    def refused(self, f, *args):
        with self.assertRaises(he.Refused):
            f(*args)

    def test_scores(self):
        bound = self.shape.bounds()
        self.assertEqual(bound[0], he.nu_add(he.nu_mul_plain(he.nu_fresh(self.pk.sh), 16 * 7), he.nu_fresh(self.pk.sh)))
        for items in (self.items, [7] * 16, [-7] * 16, [0] * 16):
            detail = {}
            answers = he.match_answer(self.shape, self.query, items, [0, 1, 3], b"c" * 32, detail)
            for i, f, data in zip((0, 1, 3), detail["floods"], answers):
                score, noise = he.match_open(self.s, self.pk, self.shape, data, 4 * i + 3)
                self.assertEqual(score, sum(x * y for x, y in zip(self.q, items[4 * i:])))
                self.assertLessEqual(abs(noise - abs(f)), bound[0])
                self.assertLessEqual(noise, bound[1])
            self.assertEqual(he.match_answer(self.shape, self.query, items, [3], b"c" * 32), answers[2:])     # what else is asked changes nothing

    def test_one_coefficient_is_extracted(self):
        """beta + <alpha, s> before the flood is that coefficient of c0 + c1 s, at every k."""
        c0, c1 = he.match_product(self.pk, self.ct, self.items, b"c" * 32)
        for i, q in enumerate(self.ps.q):
            whole = [(x + y) % q for x, y in zip(c0[i], he.schoolbook(c1[i], self.s, q))]
            self.assertEqual([(c0[i][k] + sum(a * x for a, x in zip(he.extract(c1, k, self.ps.q)[i], self.s))) % q for k in range(16)], whole)

    def test_every_value_is_as_likely_or_impossible(self):
        """What the bound on information rests on, in full for a small modulus: no value of beta has more than one F, whatever c is."""
        class Bytes:
            def __init__(self, b): self.b = b
            def read(self, n): out, self.b = self.b[:n], self.b[n:]; return out
        big, t = 10007, 16
        for b in (1, 2, 3, 37, 128, (big - t - 1) // (2 * t)):
            w = (2 * b).bit_length()
            drawn = []
            for x in range(1 << w):                      # each first draw once, with zeros after it for a second
                stream = Bytes(x.to_bytes(he.ceil_div(w, 8), "little") + bytes(2))
                f = he.flood(b, stream)
                if len(stream.b) == 2:
                    drawn.append(f)
            self.assertEqual(drawn, list(range(-b, b + 1)))
            for c in (0, 1, big // 2, big - 1, *(self.r.randrange(big) for _ in range(20))):
                self.assertEqual(len({(c + t * f) % big for f in drawn}), 2 * b + 1)

    def test_shapes_of_the_text(self):
        for x, size, by, far in (((1 << 16, 512, 1, 7, 7), 27.98, 86.88, 59.9), ((1 << 24, 512, 1, 127, 127), 32.16, 78.88, 47.7),
                                 ((1 << 24, 512, 8, 127, 127), 35.16, 78.88, 44.7), ((1 << 32, 256, 1, 127, 127), 31.16, 70.88, 40.7)):
            noise, room, b = he.match_bounds(*x)
            self.assertEqual((round(math.log2(noise), 2), round(math.log2(b), 2), round(math.log2((2 * b + 1) / noise), 1)), (size, by, far))
            sh = he.Shape(he.B12, x[0])
            self.assertTrue(he.fits(sh, room, 4) and not he.fits(sh, room + 1, 4) and noise + b == room)
            self.assertLess(abs(math.log2(he.product(he.B12.q) / (2 * b + 1)) - math.log2(x[0])), 1e-4)
        for x, _ in vectors.BAD_SHAPES:
            self.refused(he.match_bounds, *x)
            self.refused(he.MatchShape, *x)

    def test_queries_that_b_refuses(self):
        pk, ct, sh = self.pk, self.ct, self.pk.sh
        he.read_query(self.shape, self.query)
        good = cbor.decode(self.query)
        for bad in (he.query_bytes(pk, replace(ct, nu=ct.nu + 1)), he.query_bytes(pk, replace(ct, nu=ct.nu - 1)), he.query_bytes(pk, he.mod_switch(ct)),
                    he.query_bytes(pk, replace(ct, kid=bytes(32))), he.query_bytes(replace(pk, sh=replace(sh, s=4)), ct), he.query_bytes(pk, replace(ct, sh=replace(sh, s=4))),
                    he.query_bytes(pk, replace(ct, sh=replace(sh, t=1 << 24))), he.query_bytes(replace(pk, b=[[q] + [0] * 15 for q in self.ps.q]), ct),
                    self.query + b"\0", self.query[:-1], b"", b"\x01", cbor.encode({**good, "x": 0}), cbor.encode({**good, "v": 2}), cbor.encode({**good, "v": True}),
                    cbor.encode({**good, "pk": 1}), cbor.encode({"v": 1, "pk": good["pk"]}), cbor.encode({**good, "ct": good["ct"] + b"\0"})):
            self.refused(he.read_query, self.shape, bad)
        other = he.single_keygen(self.ps, 1 << 24, b"s" * 32)[1]
        self.refused(he.read_query, self.shape, he.match_query(other, self.q, 4, 7, b"e" * 32)[1])
        for q in ([8, 0, 0, 0], [0] * 3, [0] * 5):
            self.refused(he.match_query, pk, q, 4, 7, b"e" * 32)

    def test_what_else_is_refused(self):
        for asked in ([], [4], [-1, 0], [1, 0], [1, 1]):
            self.refused(he.match_answer, self.shape, self.query, self.items, asked, b"c" * 32)
        for items in ([8] + [0] * 15, [0] * 15, [0] * 17):
            self.refused(he.match_answer, self.shape, self.query, items, [0], b"c" * 32)
        data, = he.match_answer(self.shape, self.query, self.items, [1], b"c" * 32)
        good = cbor.decode(data)
        self.assertEqual(he.read_answer(data, self.ps)[:3], (self.pk.kid, T, 7))
        for kid, k in ((bytes(32), 7), (self.pk, 3)):
            self.refused(he.match_open, self.s, kid, self.shape, data, k)
        for field in ({"kid": bytes(32)}, {"t": 1 << 24}, {"t": 1 << 20}, {"k": 3}, {"k": 16}, {"b": good["b"] + b"\0"}, {"b": b"\xff" * 13}, {"a": good["a"][:-1]}, {"a": b"\xff" * len(good["a"])}, {"x": 0}):
            self.refused(he.match_open, self.s, self.pk, self.shape, cbor.encode({**good, **field}), 7)

    def test_more_noise_than_decrypts_is_refused(self):
        """Just one value of x has it: the very middle of Q."""
        room, big, zero = self.shape.bounds()[1], he.product(self.ps.q), [[0] * 16 for _ in self.ps.q]

        def opened(x): return he.match_open(self.s, self.pk, self.shape, he.answer_bytes(self.ps, self.pk.kid, T, 3, zero, [x % q for q in self.ps.q]), 3)
        self.assertEqual((opened(T * room), opened(-T * room)), ((0, room), (0, room)))
        self.assertEqual(opened(5 - 7 * T), (5, 7))
        self.refused(opened, (big - 1) // 2)

    def test_a_crafted_query(self):
        """(0, 1) passes as a query. The whole product gives up every item; one coefficient of it gives one number."""
        bad = vectors.crafted_ct(self.pk)
        whole = he.decrypt(he.mul_plain(bad, self.items), self.s)[0]
        self.assertEqual(whole, he.schoolbook(self.s, self.items))
        self.assertEqual(vectors.divide_by_secret(whole, self.s, self.ps), self.items)
        data, = he.match_answer(self.shape, he.query_bytes(self.pk, bad), self.items, [1], b"c" * 32)
        self.assertEqual(he.match_open(self.s, self.pk, self.shape, data, 7)[0], whole[7])

    def test_the_cap(self):
        row, answered = None, 0
        for period, count in ((1, 3), (1, 4), (1, 4), (1, 3), (1, 1), (2, 10), (2, 1), (1, 1), (3, 11), (3, 0)):
            try:
                row = he.tally_take(row, period, 10, count)
                answered += count
            except he.Refused:
                pass
            self.assertLessEqual(row["used"], 10)
        self.assertEqual((row, answered), ({"period": 3, "used": 0}, 20))


class Vectors(unittest.TestCase):
    def test_sections_over_toy_rings(self):
        old = dict(vectors.SETS)
        try:
            vectors.use_toys()
            for name, make in vectors.SECTIONS.items():
                with self.subTest(name):
                    self.assertTrue(json.dumps(make()))
        finally:
            vectors.SETS.update(old)

    @unittest.skipUnless(ALL, "with --all")
    def test_the_file_is_what_the_code_gives(self):
        have = json.loads((HERE / "vectors.json").read_text())
        self.assertEqual(set(have), {"format", "toy", *vectors.SECTIONS})
        for name, make in vectors.SECTIONS.items():
            with self.subTest(name):
                t = time.time()
                self.assertEqual(json.loads(json.dumps(make())), have[name])
                print(f"{name}: {time.time() - t:.1f} s", file=sys.stderr)


if __name__ == "__main__":
    unittest.main(argv=[x for x in sys.argv if x != "--all"])
