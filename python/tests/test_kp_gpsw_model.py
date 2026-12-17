"""The extension lessons' pinned vectors, checked by an independent model.

vectors/kpfame-vectors.json and vectors/gpsw-vectors.json were written by the
browser code. Every scalar is regenerated here from the same labelled seeded
stream, every MSP and polynomial is rebuilt with this model's own code, and
every recorded outcome is re-derived in exponents.
"""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import kp_gpsw_model as m  # noqa: E402
from fame_model import SeededRandom  # noqa: E402

VECTORS = ROOT.parent / "vectors"


class KpFameVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = json.loads((VECTORS / "kpfame-vectors.json").read_text(encoding="utf-8"))
        cls.rng = SeededRandom(cls.v["seed"])
        cls.master = m.kp_setup(cls.rng)
        cls.policies = {
            "alice": m.gate(2, [m.leaf("X"), m.leaf("Y")]),
            "bob": m.gate(2, [m.leaf("Y"), m.leaf("Z")]),
            "carol": m.gate(2, [m.leaf("X"), m.leaf("Z")]),
            "reuse": m.gate(1, [m.gate(2, [m.leaf("Doctor"), m.leaf("Cardio")]), m.gate(2, [m.leaf("Doctor"), m.leaf("ER")])]),
        }

    def test_master_scalars(self):
        self.assertEqual([m.hx(x) for x in self.master["a"]], self.v["master"]["a"])
        self.assertEqual([m.hx(x) for x in self.master["b"]], self.v["master"]["b"])

    def test_msps_match(self):
        for name, policy in self.policies.items():
            rows, _ = m.msp(policy)
            expected = [(r["label"], [int(x, 16) for x in r["vector"]]) for r in self.v["policies"][name]["msp"]]
            self.assertEqual(rows, expected, name)

    def test_key_scalars_match(self):
        for name in ("alice", "bob", "carol"):
            key = m.kp_keygen(self.master, self.policies[name], self.rng, name)
            pinned = self.v["keys"][name]
            self.assertEqual([m.hx(x) for x in key["r"]], [pinned["r1"], pinned["r2"]])
            self.assertEqual([m.hx(x) for x in key["sk0"]], pinned["Br"])
            self.assertEqual({str(i): m.hx(s) for i, s in key["sigma"].items()}, pinned["sigma"])
            self.assertEqual({str(j): m.hx(s) for j, s in key["sigma_prime"].items()}, pinned["sigma_prime"])

    def test_outcomes(self):
        keys = {n: m.kp_keygen(self.master, self.policies[n], self.rng, n) for n in ("alice", "bob", "carol")}
        message = 123456789
        ct = m.kp_encrypt(self.master, self.v["ciphertext"]["labels"], self.rng, self.v["ciphertext"]["nonce"], message)
        self.assertEqual([m.hx(x) for x in ct["s"]], [self.v["ciphertext"]["s1"], self.v["ciphertext"]["s2"]])
        out = self.v["outcomes"]
        self.assertEqual(m.kp_decrypt(ct, keys["alice"], self.policies["alice"]) is not None, out["alice_opens"])
        self.assertEqual(m.kp_decrypt(ct, keys["bob"], self.policies["bob"]) is not None, out["bob_opens"])
        self.assertEqual(m.kp_decrypt(ct, keys["carol"], self.policies["carol"]) == message, out["carol_authenticates"])
        spliced, owner = m.splice(self.policies["carol"], ("Alice", keys["alice"]), [("Bob", keys["bob"])])
        self.assertEqual(list(owner.values()), out["splice_donors"])
        recovered = m.kp_decrypt(ct, spliced, self.policies["carol"])
        self.assertEqual(recovered is not None, out["splice_policy_satisfied"])
        self.assertEqual(recovered == message, out["splice_authenticates"])
        gamma = m.reconstruct(m.indexed(self.policies["carol"]), set(ct["labels"]))
        self.assertEqual({str(i): m.hx(g) for i, g in gamma.items()}, out["splice_gamma"])

    def test_one_use_cost_in_the_ciphertext(self):
        rows, _ = m.msp(self.policies["reuse"])
        self.assertEqual([r[0] for r in rows if r[0].startswith("Doctor")], ["Doctor:1", "Doctor:2"])
        self.assertEqual(self.v["outcomes"]["doctor_triples_for_k"], [1, 2, 3])


class GpswVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = json.loads((VECTORS / "gpsw-vectors.json").read_text(encoding="utf-8"))
        cls.rng = SeededRandom(cls.v["seed"])
        cls.t = {a: cls.rng.non_zero_scalar(f"gpsw:t:{a}") for a in cls.v["universe"]}
        cls.y = cls.rng.scalar("gpsw:y")
        cls.straw = [cls.rng.scalar(f"gpsw:strawman:c{i}") for i in range(1, 9)]
        cls.ix = {a: i + 1 for i, a in enumerate(cls.v["universe"])}

    def test_master(self):
        self.assertEqual(m.hx(self.y), self.v["master"]["y"])
        self.assertEqual({a: m.hx(t) for a, t in self.t.items()}, self.v["master"]["t"])
        self.assertEqual(self.ix, self.v["universe_index"])
        self.assertEqual([m.hx(c) for c in self.straw[:2]], self.v["pooling"]["strawman_coefficients"])

    def tree(self):
        return ("gate", 1, [("leaf", "Night"), ("gate", 2, [("leaf", "Doctor"), ("gate", 2, [("leaf", "Cardio"), ("leaf", "ER"), ("leaf", "F1")])])])

    def test_tree_shares_and_outcomes(self):
        shares = m.gpsw_shares(self.tree(), self.y, self.rng, "tree")
        self.assertEqual({p: m.hx(v) for p, v in shares.items()}, self.v["tree"]["shares"])
        s = 987654321
        for attrs, expected in self.v["tree"]["outcomes"].items():
            got = m.gpsw_decrypt_exponent(self.tree(), shares, self.t, s, set(attrs.split(",")))
            self.assertEqual(got == s * self.y % m.P, expected, attrs)

    def fuzzy(self, omega, d):
        return ("gate", d, [("leaf", a) for a in omega], [self.ix[a] for a in omega])

    def test_fuzzy_threshold_and_subsets(self):
        f = self.v["fuzzy"]
        tree = self.fuzzy(f["omega"], f["d"])
        shares = m.gpsw_shares(tree, self.y, self.rng, f["nonce"])
        self.assertEqual({p: m.hx(v) for p, v in shares.items()}, f["shares"])
        s = 55555
        four = m.gpsw_decrypt_exponent(tree, shares, self.t, s, {"F1", "F2", "F3", "F4", "Night"})
        three = m.gpsw_decrypt_exponent(tree, shares, self.t, s, {"F1", "F2", "F3", "Night"})
        self.assertEqual(four == s * self.y % m.P, f["outcomes"]["overlap_4"])
        self.assertEqual(three is not None, f["outcomes"]["overlap_3"])
        # Two different d-subsets of the overlap interpolate to the same q(0).
        pts = {a: shares[f"0.{i + 1}"] for i, a in enumerate(f["omega"])}
        sub = lambda names: sum(  # noqa: E731
            pts[a] * l for a, l in zip(names, m.lagrange([self.ix[a] for a in names]))
        ) % m.P
        self.assertEqual(sub(["F1", "F2", "F3", "F4"]), sub(["F3", "F4", "F5", "F6"]))
        self.assertEqual(sub(["F1", "F2", "F3", "F4"]), self.y)

    def test_pooling_real_versus_strawman(self):
        p = self.v["pooling"]
        a = m.gpsw_shares(self.fuzzy(p["alice"]["omega"], 3), self.y, self.rng, p["alice"]["nonce"])
        b = m.gpsw_shares(self.fuzzy(p["bob"]["omega"], 3), self.y, self.rng, p["bob"]["nonce"])
        real_pts = [(self.ix["F1"], a["0.1"]), (self.ix["F2"], a["0.2"]), (self.ix["F3"], b["0.1"])]
        lam = m.lagrange([x for x, _ in real_pts])
        real = sum(v * l for (_, v), l in zip(real_pts, lam)) % m.P
        self.assertEqual(real == self.y, p["real_opens"])
        straw = lambda x: m.poly_at([self.y] + self.straw[:2], x)  # noqa: E731
        straw_pts = [(self.ix[n], straw(self.ix[n])) for n in ("F1", "F2", "F3")]
        lam = m.lagrange([x for x, _ in straw_pts])
        self.assertEqual(sum(v * l for (_, v), l in zip(straw_pts, lam)) % m.P == self.y, p["strawman_opens"])


if __name__ == "__main__":
    unittest.main()
