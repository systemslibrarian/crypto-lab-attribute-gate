# EXTENSION BRIEF — Attribute Gate: key-policy ABE, origins, and the standards

Binding spec: `audits/_MASTER-TEMPLATE.md` in the `crypto-lab` catalog repo (read the copy in
`../crypto-lab/` if it is cloned beside this repo, otherwise a gitignored local copy). Where this
brief and the template disagree on structure, the template wins and you report the conflict. Where
this brief is stricter on substance, the brief wins. Older copies of the template named
`CRYPTO-LAB-TEMPLATE.md` (the 2026-08-04 revision still has a theme toggle and the old deploy
file) are not the standard; do not build to them.

Written 2026-12-17 against `main` at `8059e5d`. Every file path named below was listed from that
commit. If a path has moved, find the new one and say so; do not recreate it.

---

## Why this extension exists

The lab teaches ciphertext-policy ABE well (FAME), plus FABESA's partially hidden values, RW15's
independent authorities and a bounded epoch overlay. Three things in the standard story of ABE are
not on the page:

1. **Key-policy ABE.** The policy can live in the key instead of the ciphertext. Goyal, Pandey,
   Sahai and Waters (CCS 2006) introduced it, and it is the other half of every ABE standard.
2. **Where ABE came from.** Sahai and Waters' Fuzzy IBE (EUROCRYPT 2005): decrypt when at least
   `d` attributes overlap. It is error tolerance (biometrics) and the first collusion argument.
   GPSW 2006 then grows that single threshold into a tree.
3. **How ABE is standardised and where it sits next to ordinary access control.** ETSI TS 103 532
   V1.2.1 (2021-05) specifies four CPA-secure ABKEMs, named in its clause 4.2.1.1 as
   **CP-WATERS-KEM, CP-FAME-KEM, KP-FAME-KEM and KP-GSPW-KEM**. After this extension the lab executes
   three of the four. NIST SP 800-162 defines attribute-based access control (ABAC), where a server
   enforces the same kind of policy in software.

This extension adds **three lessons**, placed after the existing four and before the Challenge
(which stays last, unchanged). It changes no existing result, vector, verdict or test.

---

## The constructions, and why these ones

### Lesson 5 — KP-FAME (FAME paper, Appendix B, Figure B.1)

The FAME paper's KP-ABE scheme says **"Same Setup as that of Fame"**. That is the reason to use
it: one `setup()` output from `src/fame/fame.ts` serves both modes, and the learner sees the same
master key issue a CP key (attribute set) and a KP key (policy). KeyGen takes an MSP `(M, π)`,
Encrypt takes an attribute set `S`, Decrypt reuses FAME's reconstruction with the roles swapped.

Read Figure B.1 from the PDF itself (catalog `EP2017-0807`), not from this summary. From the
extracted text: `sk0 = (h^{b1 r1}, h^{b2 r2}, h^{r1+r2})`; each row `i` gets `sk_{i,1}, sk_{i,2},
sk_{i,3}`, where row `i`'s first column carries `g^{d_t (M)_{i,1}}` and columns `j ≥ 2` use
per-column randomness `σ'_j` through the `H(0j ℓ t)` hash points; per-row randomness `σ_i`.
Encrypt draws `s1, s2`, sets `ct0 = (H1^{s1}, H2^{s2}, h^{s1+s2})`, one triple
`ct_{y,ℓ} = H(yℓ1)^{s1} · H(yℓ2)^{s2}` per attribute `y ∈ S`, and `ct' = T1^{s1} T2^{s2} · msg`.

**Honesty requirement.** Appendix B says correctness and security "can be proved in a manner very
similar to that of Fame". The paper does not give that proof. The page must say exactly this and
must not say "proved fully secure" for the KP scheme.

**One-use restriction, moved to the other side (derived, then measured).** FAME's §3 states its
scheme needs `π` injective and gives the indexed-copy workaround, noting **keys** grow by a factor
of `k`. That sentence is written for CP. In KP the MSP is in the key, so reusing an attribute in a
key policy means indexed copies in the key's rows, and **every ciphertext labelled with that
attribute must carry all `k` copies**: the cost moves to the ciphertext. This is the lab's
derivation, not a sentence in the paper. Present it as such, and prove it with counts the page
computes (ciphertext components for the same record with `k = 1, 2, 3`).

### Lesson 6 — Origins: Fuzzy IBE (Sahai–Waters 2005 §4) and GPSW 2006 §4

Implement **Sahai–Waters §4.1** and **GPSW §4.2 (access trees)** exactly as written, in the
Type-3 placement below. Fuzzy IBE is the single-gate case: one `d`-of-`|ω|` threshold over the
identity's attributes, key components `D_i = g^{q(i)/t_i}` for a random degree-`(d−1)` polynomial
`q` with `q(0) = y`, ciphertext `E' = M·Y^s`, `E_i = T_i^s`, and decryption over any `d`-subset
`S` of `ω ∩ ω'` by Lagrange at 0. GPSW generalises `q` to one polynomial per tree node,
`q_x(0) = q_parent(x)(index(x))`, leaf keys `D_x = g^{q_x(0)/t_i}`, and recursive `DecryptNode`.

**Type-3 placement, and why it does not repeat the BSW07 problem.** The lab's README explains that
BSW07 was rejected because several of its elements are needed in **both** source groups. These two
schemes do not have that problem: every ciphertext element (`E_i = T_i^s`) is paired only with key
elements (`D_x`), and never with another ciphertext or key element. So put `T_i, E_i ∈ G1`,
`D_x ∈ G2`, `Y = e(g, h)^y ∈ GT`. The FAME authors used exactly this asymmetric instantiation of
GPSW's KP-ABE for their benchmarks (FAME Appendix F, "the version of GPSW's KP-ABE scheme … that we
implemented in asymmetric groups"; their version is the LSSS form, GPSW Appendix A.1).

**What does not transfer.** Both papers prove selective security (Fuzzy Selective-ID under
Decisional MBDH; GPSW's Selective-Set model under DBDH) **in symmetric groups**
`e : G1 × G1 → G2` (their notation). The page must say the Type-3 instantiation is FAME's
benchmark placement and ETSI's standardised form (below), and that **the lab does not carry either
proof over to it**. Same boundary as the FABESA lesson's "the wrapper is not the theorem".

**A correction found while reading.** FAME Appendix F's decryption line says "when the set of
attributes `S` in `sk` satisfies the MSP `(M, π)` in `ct`". In KP-ABE the roles are the other way
round (the set is in the ciphertext, the MSP is in the key), as GPSW and the rest of Appendix F
have it. Treat that line as a typo; do not copy it into the page.

### Lesson 7 — Math versus a server: ABAC, and the ETSI ABE standard

- **ABAC (NIST SP 800-162).** A policy decision function evaluates the **same** policy over the
  **same** attributes and releases plaintext. Model it as software (it is not cryptography, and it
  must be labelled "modeled"). The lesson is a side-by-side over **one shared policy object**: the
  ABAC check and the ABE decryption must agree on every fixture (an independent cross-check). Then
  show the differences each side actually has, without inventing a security outcome: the ABAC store
  holds plaintext that the reference monitor guards; the ABE store holds ciphertext that no
  monitor is needed to protect. On the other side, ABAC can change a policy instantly while ABE
  cannot (the epoch lesson, Exhibit 11), and ABE's authority can read everything (exhibit 6).
- **ETSI TS 103 532 V1.2.1 (2021-05).** Read the free PDF from `etsi.org/deliver` (it downloaded
  cleanly from a sandbox while this brief was being written). Map the lab onto its clause 4:
  - 4.2.2 CP-WATERS-KEM: **not implemented** (non-goal; extension seam).
  - 4.2.3.3 CP-FAME-KEM: Exhibits 1–8 (existing).
  - 4.2.3.4 KP-FAME-KEM: Lesson 5.
  - 4.2.4 KP-GSPW-KEM: Lesson 6's GPSW (4.2.4.1 says "all the possible attributes under which
    encapsulations may be produced shall be known at setup time", which is the small-universe
    property).
  - 4.4: hybrid encryption with a PRG and XOR, CPA only. The lab uses HKDF-SHA-256 and AES-256-GCM
    instead; say so, and say neither is a CCA claim.
  - 4.5: CCA-secure variants built by re-encryption: the encryptor derandomises with a random tape
    `R = H(r‖K‖AP)` and the decryptor re-encrypts and compares (the Fujisaki–Okamoto idea; ETSI
    does not use that name), plus an AE scheme for messages. **Not implemented** (non-goal).
  - 4.7: revocation by attribute-revocation lists, or by an `EXP_TIME` condition in the policy that
    the decryptor's `CUR_TIME` must satisfy, or by regenerating the universe. Link this to the
    existing epoch lesson; do not implement ETSI's mechanism.
  - Clause 5's roles and functions, 6.2's X.509 mapping and 6.3.3's SAML mapping: one sentence each,
    with clause numbers, no implementation.

  **The PDF's maths does not survive text extraction** (subscripts and Greek letters drop out). Read
  4.2.3.4 and 4.2.4 from the rendered PDF, record in `docs/accuracy-findings.md` which group each
  ETSI element lives in, and compare with the lab's placement. **Record any difference as a
  finding. Do not silently "align" the lab to ETSI.** In particular, 4.2.4.2 appears to derive the
  per-attribute exponents from a hash of the attribute string rather than drawing them
  independently. Confirm that from the rendered page before writing it anywhere.
- **ETSI TS 103 458 V1.1.1 (2018-06).** High-level requirements and use cases (mobile, federated
  WLAN, IoT, cloud). One card with its use-case list, cited by clause.

---

## §1 SCOPE

**In:**
- KP-FAME (Fig. B.1) over the existing BLS12-381 code, reusing `setup()`, the MSP code
  (`src/fame/msp.ts`), hash-to-curve and the KEM/HKDF/AES-GCM wrapper (`src/fame/kem.ts`) without
  changing their existing behaviour.
- Sahai–Waters Fuzzy IBE §4.1 (small universe, fixed `d`) and GPSW §4.2 (access trees of threshold
  gates), Type-3 placement as above.
- The naive **"key per attribute"** strawman from Sahai–Waters §3 as a **visibly broken** mode:
  independent per-attribute keys that two users can pool. This is the "before" picture for the
  collusion argument.
- An ABAC decision function (modeled) sharing the lab's policy objects.
- ETSI TS 103 532 and 103 458 mapping cards; NIST SP 800-162 card.

**Non-goals** (each gets a one-line "what this isn't" note in the UI):
- CP-WATERS-KEM (ETSI 4.2.2). ETSI's visible clause text cites no source; check its bibliography
  before naming one (Waters' 2011 CP-ABE, catalog `CL593`, is the likely candidate).
- CCA-secure ABKEMs (ETSI 4.5) and any CCA claim.
- Sahai–Waters' large-universe construction (§6) and GPSW's large universe (§5) and key delegation
  (§6).
- Non-monotone policies (Ostrovsky–Sahai–Waters, catalog `EP2007-0323`).
- ETSI's revocation, X.509, SAML and CoAP mechanisms.
- Any proof for the Type-3 instantiations of Sahai–Waters or GPSW.
- A second Challenge. The existing Challenge, its evidence file and its mutations are untouched.

---

## §1 SECURITY / CORRECTNESS INVARIANTS

Each is an acceptance check. Expected outcomes come from the papers' equations, never from running
the lab's own code and recording what it printed.

1. **One authority, two modes.** The same `setup()` object issues a CP key and a KP key in the same
   run; the KP decryption of a KP ciphertext and the CP decryption of a CP ciphertext both
   authenticate. Test: no second `setup()` call appears on the KP path (count calls).
2. **KP correctness against the policy, not the code.** For a fixture table of (policy, attribute
   set, expected open/closed) **written by hand from the policy semantics**, KP-FAME, GPSW and the
   existing CP-FAME (with roles swapped) agree with the table. Include threshold gates and a
   repeated attribute.
3. **KP collusion fails, by a computed term.** Alice holds `X AND Y`, Bob holds `Y AND Z`, the record
   is labelled `{X, Z}`. Neither opens it. A spliced key that takes Alice's `X` row and Bob's `Z`
   row and claims `X AND Z` passes the policy check and **fails to authenticate**. The page shows
   the leftover factor and recomputes it by a second route (as the CP exhibit 5 does). Also run
   GPSW's own example from its introduction: same two keys, record labelled `{Y}`.
4. **One-use cost moves to the ciphertext.** For a KP key policy that reuses an attribute `k` times,
   the ciphertext for a record labelled with that attribute has exactly `k` per-attribute triples
   for it. Measured for `k = 1, 2, 3`, and compared with the CP case (key grows). An attempt
   without indexed copies trips the existing `ATTRIBUTE_REUSED` invariant.
5. **GPSW needs no indexed copies.** A GPSW tree with the same attribute at two leaves issues two
   independent leaf keys and decrypts. This is a statement about GPSW §4's key generation (one
   `D_x` per leaf, each paired with the one `E_i` for that attribute); the page must not extend it
   to a claim about GPSW's proof.
6. **Fuzzy IBE threshold, both sides of the line.** With `|ω ∩ ω'| = d` decryption authenticates;
   with `d − 1` it fails closed. Two **different** `d`-subsets of the overlap give byte-identical
   `GT` values (computed both ways and compared on screen).
7. **The strawman breaks, the real scheme does not.** In "key per attribute" mode, two users whose
   attributes only jointly reach `d` pool their components and **open** the record. This shows as
   ALARM, never success, and is never the default. The same users in the real scheme cannot,
   because their components lie on different random polynomials. The page shows the two
   interpolations disagreeing at 0.
8. **Small universe is measured.** The GPSW/Fuzzy public key has one `G1` element per universe
   attribute plus `Y`. The page counts it as the universe grows and compares it with FAME's
   public key, which does not grow. Counted, not asserted.
9. **ABAC and ABE agree on the policy, and disagree only where stated.** Every fixture's ABAC
   decision equals the ABE open/closed outcome. Any difference the page describes between the two
   is a property it shows with its own data (who holds plaintext, whether a policy change affects
   existing records).
10. **No existing result moves.** `vectors/fame-vectors.json`, the KAT suites, the existing claims,
    the Challenge evidence and the existing README exhibit text for Exhibits 1–11 are unchanged.
    (Renumbering the Challenge to follow the new exhibits is allowed; changing its content is not.)

---

## §1 ARCHITECTURE

Follow the existing per-lesson pattern (`src/fabesa/`, `src/rw15/`, `src/revocation/`, each with
its own `ui/*.ts`). Proposed new modules (proposals, not existing files):

- `src/kpfame/kpfame.ts` (KeyGen/Encrypt/Decrypt for Fig. B.1, importing `setup` from
  `src/fame/fame.ts`), `src/kpfame/collusion.ts`, `src/kpfame/*.test.ts`
- `src/gpsw/tree.ts` (threshold trees, top-down polynomials, `DecryptNode`), `src/gpsw/gpsw.ts`,
  `src/gpsw/fuzzy.ts` (the single-gate case and the strawman), `src/gpsw/*.test.ts`
- `src/abac/pdp.ts` (modeled decision function over the shared policy type)
- `src/ui/kp.ts`, `src/ui/origins.ts`, `src/ui/standards.ts`
- Extend `python/fame_model.py`'s exponent-level model, or add a sibling model, to cover KP-FAME
  and GPSW, so the Python side independently checks the new algebra as it already does for FAME.
  The browser stays authoritative for the real BLS12-381 run.

Tests live beside the code as `src/**/*.test.ts`. KATs: generate `vectors/kpfame-vectors.json` and
`vectors/gpsw-vectors.json` with the existing `vectors:update` pattern. **Pin them only after the
Python model agrees with them.** A vector file that only the lab has ever produced proves nothing.

---

## §1 UI

Three new sections after the epoch lesson and before the Challenge, in the lab's existing section
style:

- **5. "Put the policy in the key."** Opens on GPSW §7's audit-log scenario, written in our own
  words: log entries labelled with attributes (user, date, kind of data), analyst keys carrying
  policies. A small grid of real decryptions (analysts × entries). Then a side-by-side card: "where
  the policy lives" in CP versus KP, generated from the **same** authority in this run. Then the KP
  splice (invariant 3) and the one-use cost meter (invariant 4).
- **6. "Where ABE came from."** First the strawman: give two people per-attribute keys and let them
  pool them (ALARM). Then Fuzzy IBE: a feature-set picker standing in for a biometric reading, an
  overlap slider for `d`, the polynomial drawn **as points over `Z_p`** (no smooth curve; see §2
  "Visual honesty"), and the two-subsets comparison. Then the GPSW tree: build a tree of threshold
  gates, see one polynomial per node, and decrypt. Last, the small-versus-large universe counter.
- **7. "Math or a server?"** ABAC decision and ABE decryption over one policy, then the ETSI clause
  map as a table the lab fills from its own implemented/not-implemented state, then the TS 103 458
  use cases and the SP 800-162 card.

Stacks below 640 px. Every new interactive control has a visible label.

---

## §1 VISUAL SEMANTICS

- A spliced KP key that passes the policy check but fails authentication reads as **blocked (the
  system is working)**, not as an error, the same as the CP collusion exhibit.
- The strawman opening the record reads as **ALARM** (a broken design succeeded), with icon, text
  and colour.
- Fuzzy decryption below threshold reads as **refused**, naming the overlap count and `d`.
- The ABAC panel carries a persistent "modeled, not cryptography" tag.
- State is never shown by colour alone. Check in grayscale and deuteranopia.

---

## §1 EDGE CASES (each fails closed with a named reason)

- KP policy over an attribute absent from the record: `ATTR_MISSING` (reuse the existing codes in
  `src/fame/codes.ts` where they fit; add new codes only where none fits, and list them).
- Fuzzy `d` larger than `|ω|`: refuse at KeyGen, naming both numbers.
- `d = 0`, or an empty identity set: refuse.
- An attribute outside the small universe for GPSW/Fuzzy: refuse at **encryption**. This is the
  small-universe property; cite ETSI 4.2.4.1.
- A threshold gate with `k > num`: `MALFORMED_POLICY`.
- A tree whose index assignment repeats a child index under one parent: refuse (GPSW needs distinct
  `index(x)`).
- Changing any input retires every verdict computed from it, and says so (§4.1b retirement).
  Re-selecting the same value does not (no-op guard).

---

## §1 EXTENSION SEAMS (mark `// [extension] point`, do not build)

- CP-WATERS-KEM, to complete ETSI's four.
- GPSW §6 key delegation (a key holder derives a more restrictive key).
- An ETSI 4.5-style CCA transform around the KEMs.

---

## §2 TEACH

- Plain-language openers (2–4 sentences, no maths) for each of the three lessons.
- **Show the headline mechanisms**: the policy moving from ciphertext to key; the per-user random
  polynomial that makes pooling useless; the same policy enforced by a function versus by algebra.
- **Break it yourself**: the KP splice; the strawman pooling; dropping the overlap below `d`.
- **Visual honesty**: Fuzzy IBE's polynomial lives over `Z_p`. Draw its points (and, if you draw a
  curve at all, label it as an illustration over the reals). Do not draw a smooth curve through the
  shares as if it were the object.
- **Copyright**: ideas are not copyrighted. Recreate figures from the papers' concepts and the lab's
  own computed data, in the lab's own design; never trace a paper's figure, layout, labels or
  styling. Quote minimally from any one article (one short quotation at most); paraphrase the rest.
  ETSI documents carry an explicit reproduction restriction: cite clause numbers and paraphrase,
  never reproduce ETSI text or formulas verbatim beyond a few words.

---

## §2.2 FURTHER READING — add these entries to `src/reading.ts`

Read the relevant sections of each before writing its "what to look for" note. Verify every DOI's
title, authors, venue, pages and year against Crossref and record the check date, as the existing
entries do. **Do not take a DOI from this table on trust:** two have no DOI in the catalog row.

| Exhibit(s) | Work | Catalog ID | Identifier |
|---|---|---|---|
| Lesson 6 | Sahai, Waters, "Fuzzy Identity-Based Encryption", EUROCRYPT 2005 | `CL433` (saved copy is the 2004 ePrint version, `2004/086`) | catalog row has no DOI; expected `10.1007/11426639_27` (confirm via Crossref before use) |
| Lessons 5, 6 | Goyal, Pandey, Sahai, Waters, "Attribute-Based Encryption for Fine-Grained Access Control of Encrypted Data", CCS 2006 | `CL305` | catalog row has no DOI; expected `10.1145/1180405.1180418` (confirm via Crossref before use) |
| Lesson 5 | Agrawal, Chase, "FAME", CCS 2017, Appendix B and F | `EP2017-0807` | already in `src/reading.ts` — add the KP lesson as a supported exhibit with its own note |
| Lesson 7 | ETSI TS 103 532 V1.2.1 (2021-05) | — | no DOI; official URL under `etsi.org/deliver/etsi_ts/103500_103599/103532/01.02.01_60/` |
| Lesson 7 | ETSI TS 103 458 V1.1.1 (2018-06) | — | no DOI; official URL under `etsi.org/deliver/etsi_ts/103400_103499/103458/01.01.01_60/` |
| Lesson 7 | Hu et al., NIST SP 800-162 (2014, updates to 2019-08-02) | — | `10.6028/NIST.SP.800-162` |

Distinguish ePrint, conference and journal versions in the citation, per §2.2.

---

## ACCEPTANCE CHECKS (enforceable, not prose)

1. **Unit (Vitest):** every invariant above has a named test. Fixture expectations are written from
   the papers or the policy semantics. **A test that compares the lab to its own earlier output is
   not one of them.**
2. **Python model:** KP-FAME and GPSW exponent-level checks pass and agree with the pinned vectors.
3. **Claims (`e2e/claims.spec.ts`):** for each new lesson, the headline is recomputed from values on
   screen; each fail-closed path is driven and the page names its cause; retirement and the no-op
   guard are tested.
4. **§4.1d negative claims:** the page's "does NOT buy" statements are tested: no CCA, no Type-3
   proof transfer, no revocation from the KP scheme, the authority can still read everything in KP
   mode (mint a key, decrypt).
5. **Mutations (`scripts/mutations.mjs`):** for every rendered verdict, a mutation that breaks **the
   mechanism behind it**, not the displayed flag. Minimum set:
   - the KP reconstruction coefficients;
   - the per-user polynomial (make every user share one polynomial: the strawman pooling must then
     succeed in the "real" mode and the test must catch it);
   - the Fuzzy threshold comparison (`≥ d` to `> d`);
   - the GPSW `index` used in `q_x(0) = q_parent(x)(index(x))`;
   - the KP ciphertext's per-copy triples (drop one copy);
   - the ABAC/ABE agreement check.

   Build succeeds, bundle hash changes, the owning test fails, restore. Per §4.1c, commit real work
   before mutating.
6. **Accessibility:** zero axe violations, with every new panel driven into its post-interaction
   and failure states before scanning.
7. **README:** extend "What It Is", the numbered "Exhibits" list, "What Can Go Wrong", "Real-World
   Usage" (ETSI) and "Primary Sources". Restructure nothing.
8. **Accuracy ledger:** record the ETSI group-placement comparison and the FAME Appendix F typo in
   `docs/accuracy-findings.md`, creating it if it does not exist.

## Hand-off to the catalog

Do not edit the catalog from this repo. When done, report so the `crypto-lab` hub session can
update the card text, `concept-coverage.md` (§47 and §9 both describe this lab) and the corpus
entry.

---

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
