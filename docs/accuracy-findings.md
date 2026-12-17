# Accuracy findings — Exhibits 12–14

Things found while reading the sources for the key-policy, origins and ABAC/ETSI lessons, and how the lab handles each. A finding records a difference; it never silently "aligns" the lab to a source.

ETSI documents restrict reproduction. Every ETSI point below is cited by clause and paraphrased; no ETSI text or formula is copied. The ETSI TS 103 532 maths does not survive PDF text extraction (subscripts and Greek letters drop out), so clauses 4.2.3.4 and 4.2.4 were read from rendered page images of V1.2.1 (2021-05), pages 25–33.

## F-1. Group placement: the lab against ETSI TS 103 532

| Element | KP-FAME-KEM (ETSI 4.2.3.4) | Lab, Exhibit 12 (FAME Fig. B.1) | Agree? |
|---|---|---|---|
| Key base `sk0` (three elements) | second source group | `G2` | yes |
| Per-row key triples | first source group | `G1` | yes |
| Ciphertext base `ct0` (three elements) | second source group | `G2` | yes |
| Per-attribute ciphertext triples | first source group | `G1` | yes |
| Encapsulated key | target group | `GT` | yes |

ETSI's KP-FAME-KEM takes a randomly chosen generator of the first group (a random power of the standard generator) as the base for the key's `g` terms; the lab's FAME setup uses the standard `G1` generator for `g` (and hashes attribute and column labels to `G1`, as FAME's `H` does). That changes no placement and no equation the lab displays, and is not a claim about the security of either choice.

| Element | KP-GSPW-KEM (ETSI 4.2.4) | Lab, Exhibit 13 (GPSW §4) | Agree? |
|---|---|---|---|
| Per-attribute public key `T_i` | first source group | `G1` | yes |
| Public `Y` | target group, `e(g1, g2)^a` | `GT`, `e(g1, g2)^y` | yes |
| Per-attribute ciphertext element | first source group, `T_i^u` | `G1`, `T_i^s` | yes |
| Key component per row or leaf | second source group | `G2`, `D_x = g2^{q_x(0)/t_i}` | yes |

Placement agrees throughout. Two construction differences remain, recorded as F-2 and F-3.

## F-2. ETSI derives the GPSW exponents from a hash; GPSW and the lab draw them independently

In ETSI 4.2.4.2 each per-attribute exponent `t_i` is computed by hashing a master secret together with the attribute string, rather than drawn uniformly per attribute as in GPSW §4. The lab follows the paper: `t_i` is drawn independently at setup, one per universe attribute. Consequences the lab does not model: ETSI's setup can recompute any `t_i` from the secret and the name, while the lab must store the table. The small-universe restriction is the same in both (ETSI 4.2.4.1: every attribute must be known at setup), and the lab enforces it at encryption.

ETSI also states KP-GSPW in matrix (MSP/LSSS) form, as in GPSW's own appendix, where the lab builds GPSW §4's threshold trees with one polynomial per gate. The two are equivalent for the monotone policies the lab offers; the lab's tree form is the one the origins lesson teaches.

## F-3. An apparent inconsistency in ETSI's KP-GSPW decapsulation, as rendered

Reading 4.2.4.2–4.2.4.5 from the rendered pages: the public key includes `x = g2^b` and `y = e(g1, g2)^a`; key generation shares `a` through the MSP and raises `x` to `share / t_i`; encapsulation outputs `K = y^u` with ciphertext elements `T_i^u`; decapsulation multiplies pairings of those ciphertext elements with the key elements raised to the reconstruction coefficients. Worked through, that product is `e(g1, g2)^{a·b·u}`, while the encapsulated key is `e(g1, g2)^{a·u}`. The two agree only if `b = 1`, or if a factor of `b` is removed somewhere this reading did not see.

This may be a reading error on our side, a rendering artefact or a typo in the standard. It is recorded, not resolved. The lab does not use `b`: its GPSW key components are `g2^{q_x(0)/t_i}` as in the paper, and its decryptions authenticate. Nothing on the page claims the lab matches ETSI's KP-GSPW-KEM byte for byte; Exhibit 14's clause map says the lab implements GPSW's construction in the same placement.

## F-4. FAME Appendix F: a set/MSP role swap in the KP-GPSW decryption sentence

FAME Appendix F, describing the GPSW KP-ABE scheme the authors benchmarked in asymmetric groups, says decryption works when the attribute set in the key satisfies the MSP in the ciphertext. In key-policy ABE it is the other way round: the set is in the ciphertext and the MSP is in the key, as GPSW and the rest of Appendix F have it. The lab treats the sentence as a typo and does not repeat it.

## F-5. FAME Appendix B states a proof route but gives no proof

Appendix B introduces the key-policy scheme with "Same Setup as that of Fame" and says correctness and security can be proved in a manner very similar to FAME's. The paper does not give that proof. Exhibit 12's scope disclosure says so and the page never says "proved fully secure" for the key-policy scheme. The claims suite tests that sentence.

## F-6. The one-use cost moving to the ciphertext is the lab's derivation

FAME §3 requires the row map to be injective, gives the indexed-copy workaround and notes that keys grow by a factor of `k`. That sentence is written for the ciphertext-policy scheme. That a key policy reusing an attribute `k` times forces every ciphertext labelled with it to carry all `k` copies is this lab's derivation for the key-policy side, not a sentence in the paper. The page labels it as such and measures it (`k = 1, 2, 3`).

## F-7. The strawman is the design Sahai–Waters set aside, and only that

Sahai–Waters §3 ("Other Approaches") considers issuing a separate key for each attribute and rejects it because users can pool keys. The lab's strawman gives every holder of an attribute the same component, all on one global polynomial, which is that design reduced to its essential flaw. It is never the default, opening a record with it reads as ALARM, and the origins lesson's next step shows the real scheme's per-user polynomials refusing the same pooling.

## F-8. No proof transfer to the Type-3 placement

Sahai–Waters prove selective-ID security under Decisional MBDH and GPSW prove selective-set security under DBDH, both in symmetric pairing groups. FAME's authors benchmark GPSW in asymmetric groups and ETSI standardises that form; neither is a proof for it, and the lab claims none. Exhibit 13's disclosure says this and the claims suite checks it.

## F-9. ABAC is modeled

The ABAC column in Exhibit 14 is a decision function written as plain code that shares nothing with the matrix code, so it can cross-check the decryptions. It is not an implementation of any ABAC product or of SP 800-162's architecture, and the page tags it "MODELED, NOT CRYPTOGRAPHY". The two differences the page describes (where the plaintext sits, and what a policy change does to an existing record) are measured in the run, not asserted.
