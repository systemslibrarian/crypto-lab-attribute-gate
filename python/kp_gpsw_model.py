"""Independent exponent-level model of KP-FAME (FAME Appendix B) and of
GPSW 2006 §4.2 / Sahai-Waters 2005 §4.1, for the extension lessons.

Each group element is represented by its exponent, so a pairing is a product
in Z_p and hash-to-curve points are replaced by hash scalars. It shares no
code with the TypeScript: it regenerates the browser's seeded scalars from
the labelled SHA-256 stream, builds MSPs and GPSW polynomials itself, and
checks the outcomes the browser pinned in vectors/*.json. It is an algebraic
cross-check, not an implementation of the schemes on a curve.
"""

from __future__ import annotations

import hashlib

from fame_model import ORDER, SeededRandom

P = ORDER


def inv(x):
    return pow(x % P, P - 2, P)


def hx(x):
    return format(x % P, "064x")


def h_scalar(*parts):
    digest = hashlib.sha256(b"kp-gpsw-model-v1\0" + b"\0".join(str(p).encode() for p in parts)).digest()
    return int.from_bytes(digest, "big") % P


# --- policies and MSPs (Shamir at every gate, as described in src/fame/msp.ts) ---

def leaf(name):
    return ("leaf", name)


def gate(k, children):
    return ("gate", k, children)


def msp(policy):
    """Rows (label, vector) in left-to-right leaf order, with the one-use transform."""
    width = 1
    vectors = []

    def walk(node, vector):
        nonlocal width
        if node[0] == "leaf":
            vectors.append((node[1], vector))
            return
        _, k, children = node
        base = vector + [0] * (width - len(vector))
        if k == 1:
            for c in children:
                walk(c, list(base))
            return
        start = width
        width += k - 1
        for idx, c in enumerate(children, 1):
            row = list(base) + [0] * (start - len(base))
            row += [pow(idx, e, P) for e in range(1, k)]
            walk(c, row)

    walk(policy, [1])
    seen = {}
    rows = []
    for name, vector in vectors:
        seen[name] = seen.get(name, 0) + 1
        rows.append((f"{name}:{seen[name]}", [v % P for v in vector + [0] * (width - len(vector))]))
    return rows, width


def lagrange(points):
    out = []
    for i, xi in enumerate(points):
        acc = 1
        for j, xj in enumerate(points):
            if i != j:
                acc = acc * (-xj) % P * inv(xi - xj) % P
        out.append(acc)
    return out


def reconstruct(policy, held):
    """gamma by row index (1-based), or None if the policy is not satisfied."""
    counter = [0]

    def ok(node):
        if node[0] == "leaf":
            return node[1] in held
        return sum(1 for c in node[2] if ok(c)) >= node[1]

    rows_of_leaf = {}

    def number(node):
        if node[0] == "leaf":
            counter[0] += 1
            rows_of_leaf[id(node)] = counter[0]
        else:
            for c in node[2]:
                number(c)

    if not ok(policy):
        return None
    number(policy)
    gamma = {}

    def collect(node, mult):
        if node[0] == "leaf":
            r = rows_of_leaf[id(node)]
            gamma[r] = (gamma.get(r, 0) + mult) % P
            return
        chosen = [(i + 1, c) for i, c in enumerate(node[2]) if ok(c)][: node[1]]
        basis = lagrange([i for i, _ in chosen])
        for (i, c), b in zip(chosen, basis):
            collect(c, mult * b % P)

    collect(policy, 1)
    return {r: g for r, g in gamma.items() if g}


def indexed(policy):
    """Rename leaves to their indexed labels, so `held` can be indexed labels."""
    seen = {}

    def walk(node):
        if node[0] == "leaf":
            seen[node[1]] = seen.get(node[1], 0) + 1
            return ("leaf", f"{node[1]}:{seen[node[1]]}")
        return ("gate", node[1], [walk(c) for c in node[2]])

    return walk(policy)


# --- KP-FAME, Figure B.1, in exponents ---

def kp_setup(rng):
    a = (rng.non_zero_scalar("a1"), rng.non_zero_scalar("a2"))
    b = (rng.non_zero_scalar("b1"), rng.non_zero_scalar("b2"))
    d = (rng.scalar("d1"), rng.scalar("d2"), rng.scalar("d3"))
    return {"a": a, "b": b, "d": d}


def kp_keygen(master, policy, rng, nonce):
    tag = f"@kp:{nonce}"
    r1, r2 = rng.scalar(f"r1{tag}"), rng.scalar(f"r2{tag}")
    a, b, d = master["a"], master["b"], master["d"]
    br = (b[0] * r1 % P, b[1] * r2 % P, (r1 + r2) % P)
    rows, width = msp(policy)
    sigma_prime = {j: rng.scalar(f"sigmaPrime:{j}{tag}") for j in range(2, width + 1)}
    comps = {}
    sigmas = {}
    for i, (label, vec) in enumerate(rows, 1):
        si = rng.scalar(f"sigma:{i}{tag}")
        sigmas[i] = si
        parts = []
        for t in range(2):
            e = sum(h_scalar("attr", label, l + 1, t + 1) * br[l] for l in range(3)) * inv(a[t])
            e += si * inv(a[t]) + d[t] * vec[0]
            for j in range(2, width + 1):
                col = sum(h_scalar("col", j, l + 1, t + 1) * br[l] for l in range(3)) * inv(a[t]) + sigma_prime[j] * inv(a[t])
                e += col * vec[j - 1]
            parts.append(e % P)
        third = (-si + d[2] * vec[0] - sum(sigma_prime[j] * vec[j - 1] for j in range(2, width + 1))) % P
        comps[i] = (parts[0], parts[1], third)
    return {"rows": rows, "width": width, "sk0": br, "comps": comps, "r": (r1, r2), "sigma": sigmas, "sigma_prime": sigma_prime}


def kp_encrypt(master, labels, rng, nonce, message):
    tag = f"@kpct:{nonce}"
    s = (rng.scalar(f"s1{tag}"), rng.scalar(f"s2{tag}"))
    a, d = master["a"], master["d"]
    ct0 = (a[0] * s[0] % P, a[1] * s[1] % P, (s[0] + s[1]) % P)
    ct = {y: tuple(sum(h_scalar("attr", y, l + 1, t + 1) * s[t] for t in range(2)) % P for l in range(3)) for y in labels}
    prime = ((d[0] * a[0] + d[2]) * s[0] + (d[1] * a[1] + d[2]) * s[1] + message) % P
    return {"labels": labels, "ct0": ct0, "ct": ct, "prime": prime, "s": s}


def kp_decrypt(ct, key, policy):
    gamma = reconstruct(indexed(policy), set(ct["labels"]))
    if gamma is None:
        return None
    num = ct["prime"]
    den = 0
    for l in range(3):
        num += sum(ct["ct"][key["rows"][i - 1][0]][l] * g for i, g in gamma.items()) * key["sk0"][l]
        den += sum(key["comps"][i][l] * g for i, g in gamma.items()) * ct["ct0"][l]
    return (num - den) % P


def splice(policy, base, donors):
    rows, width = msp(policy)
    comps, owner = {}, {}
    for i, (label, vec) in enumerate(rows, 1):
        for name, k in [base] + donors:
            match = [j for j, (lb, v) in enumerate(k["rows"], 1) if lb == label and v[: len(vec)] == vec]
            if match:
                comps[i] = k["comps"][match[0]]
                owner[i] = name
                break
    return {"rows": rows, "width": width, "sk0": base[1]["sk0"], "comps": comps}, owner


# --- GPSW / Fuzzy IBE, in exponents ---

def poly_at(coeffs, x):
    return sum(c * pow(x, i, P) for i, c in enumerate(coeffs)) % P


def gpsw_shares(tree, y, rng, nonce, coeffs_for=None):
    """q_x(0) for every node path, top-down. tree nodes: ('leaf', a) or ('gate', k, children, indexes|None)."""
    shares = {}

    def walk(node, value, path):
        shares[path] = value
        if node[0] == "leaf":
            return
        k, children = node[1], node[2]
        idx = node[3] if len(node) > 3 and node[3] else list(range(1, len(children) + 1))
        coeffs = coeffs_for(path, value, k) if coeffs_for else [value] + [rng.scalar(f"gpsw:key:{nonce}:{path}:c{m}") for m in range(1, k)]
        for i, c in enumerate(children):
            walk(c, poly_at(coeffs, idx[i]), f"{path}.{i + 1}")

    walk(tree, y, "0")
    return shares


def gpsw_decrypt_exponent(tree, shares, t, s, gamma):
    """Exponent of DecryptNode(root), i.e. s * q_root(0), or None."""

    def node(n, path):
        if n[0] == "leaf":
            if n[1] not in gamma:
                return None
            # e(E_i, D_x) = e(g, h)^(t_i s * q_x(0) / t_i)
            return (t[n[1]] * s) % P * (shares[path] * inv(t[n[1]])) % P
        k, children = n[1], n[2]
        idx = n[3] if len(n) > 3 and n[3] else list(range(1, len(children) + 1))
        got = [(idx[i], node(c, f"{path}.{i + 1}")) for i, c in enumerate(children)]
        got = sorted([g for g in got if g[1] is not None])[:k]
        if len(got) < k:
            return None
        lam = lagrange([x for x, _ in got])
        return sum(v * l for (_, v), l in zip(got, lam)) % P

    return node(tree, "0")
