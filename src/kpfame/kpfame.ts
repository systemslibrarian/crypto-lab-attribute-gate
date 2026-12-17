/**
 * KP-FAME: FAME's key-policy scheme (Agrawal & Chase, CCS 2017, Appendix B,
 * Figure B.1), over the same Type-3 groups and the SAME Setup as the CP scheme
 * in src/fame/fame.ts. The figure itself says "Same Setup as that of Fame", so
 * this module imports nothing that creates an authority: one `setup()` object
 * issues CP keys (attribute sets) and KP keys (policies) side by side.
 *
 *   KeyGen(msk, (M, pi))
 *     sk0    = (h^(b1 r1), h^(b2 r2), h^(r1 + r2))
 *     sk_i,t = prod_l H(pi(i) l t)^(Br_l / a_t) * g^(sigma_i / a_t) * g^(d_t M_i1)
 *              * prod_{j>=2} ( prod_l H(0 j l t)^(Br_l / a_t) * g^(sigma'_j / a_t) )^(M_ij)
 *     sk_i,3 = g^(-sigma_i) * g^(d3 M_i1) * prod_{j>=2} g^(-sigma'_j M_ij)
 *   Encrypt(pk, S, msg)
 *     ct0    = (H1^s1, H2^s2, h^(s1 + s2))
 *     ct_y,l = H(y l 1)^s1 * H(y l 2)^s2            for every y in S
 *     ct'    = T1^s1 * T2^s2 * msg
 *   Decrypt  as FAME's, with ct_pi(i) in num and sk_i in den, and no sk'.
 *
 * Proof status. Appendix B says correctness and security can be proved in a
 * manner very similar to FAME's; the paper does not give that proof, and this
 * lab does not supply one.
 *
 * One-use restriction, on the other side. FAME needs pi injective. In KP the
 * MSP is in the KEY, so a key policy that names an attribute k times has rows
 * labelled `Doctor:1 .. Doctor:k`, and a ciphertext labelled Doctor must carry
 * a triple for every copy, because the encryptor cannot know which copy a
 * future key will use. The k-fold growth moves from keys (CP) to ciphertexts
 * (KP). That is this lab's derivation, not a sentence in the paper; the page
 * shows it with counts.
 */
import {
  G1_IDENTITY,
  L_INDICES,
  T_INDICES,
  addMod,
  divMod,
  g1Inv,
  g1Mul,
  g1Pow,
  g1Product,
  g2Pow,
  gtDiv,
  gtMul,
  gtPow,
  gtProduct,
  hashAttribute,
  hashColumn,
  mod,
  mulMod,
  pairing,
  g2,
  type G2Point,
  type GTElement,
} from '../fame/bls';
import type { G1Triple, MasterSecretKey, PublicKey } from '../fame/fame';
import { policyToMsp, reconstruct, type Msp, type Reconstruction } from '../fame/msp';
import { indexedLabel } from '../fame/oneuse';
import type { PolicyNode } from '../fame/policy';
import type { RandomSource } from '../fame/rand';

export interface KpKey {
  readonly policy: PolicyNode;
  readonly msp: Msp;
  readonly sk0: readonly [G2Point, G2Point, G2Point];
  /** Row index (1-based) -> (sk_i,1, sk_i,2, sk_i,3). */
  readonly rows: ReadonlyMap<number, G1Triple>;
}

/** Demo bookkeeping, never read by decrypt. */
export interface KpKeyWitness {
  readonly r1: bigint;
  readonly r2: bigint;
  readonly Br: readonly [bigint, bigint, bigint];
  readonly sigma: ReadonlyMap<number, bigint>;
  /** sigma'_j for j = 2..columns, indexed by j. */
  readonly sigmaPrime: ReadonlyMap<number, bigint>;
}

export interface KpCiphertext {
  /** The indexed labels this ciphertext carries, e.g. `Doctor:1`. */
  readonly labels: readonly string[];
  readonly ct0: readonly [G2Point, G2Point, G2Point];
  readonly ct: ReadonlyMap<string, G1Triple>;
  readonly ctPrime: GTElement;
}

export interface KpCiphertextWitness {
  readonly s1: bigint;
  readonly s2: bigint;
  readonly encapsulated: GTElement;
}

/** `Doctor` with k copies -> `Doctor:1 .. Doctor:k`, for every name. */
export function expandLabels(names: readonly string[], copies: number): string[] {
  if (!Number.isInteger(copies) || copies < 1) throw new RangeError(`copies must be a positive integer, got ${copies}`);
  return names.flatMap((n) => Array.from({ length: copies }, (_, i) => indexedLabel(n, i + 1)));
}

export function kpKeygen(
  msk: MasterSecretKey,
  policy: PolicyNode,
  rng: RandomSource,
  nonce: string,
): { key: KpKey; witness: KpKeyWitness } {
  const msp = policyToMsp(policy);
  const tag = `@kp:${nonce}`;
  const r1 = rng.scalar(`r1${tag}`);
  const r2 = rng.scalar(`r2${tag}`);
  const [b1, b2] = msk.b;
  const Br: readonly [bigint, bigint, bigint] = [mulMod(b1, r1), mulMod(b2, r2), addMod(r1, r2)];
  const sk0: readonly [G2Point, G2Point, G2Point] = [g2Pow(msk.h, Br[0]), g2Pow(msk.h, Br[1]), g2Pow(msk.h, Br[2])];

  const sigmaPrime = new Map<number, bigint>();
  for (let j = 2; j <= msp.columns; j++) sigmaPrime.set(j, rng.scalar(`sigmaPrime:${j}${tag}`));

  const rows = new Map<number, G1Triple>();
  const sigma = new Map<number, bigint>();
  for (const row of msp.rows) {
    const si = rng.scalar(`sigma:${row.index}${tag}`);
    sigma.set(row.index, si);
    const m1 = row.vector[0]!;
    const parts = T_INDICES.map((t) => {
      const at = msk.a[t - 1];
      let acc = g1Mul(
        g1Product(L_INDICES.map((l) => g1Pow(hashAttribute(row.label, l, t), divMod(Br[l - 1], at)))),
        g1Pow(msk.g, divMod(si, at)),
      );
      acc = g1Mul(acc, g1Pow(msk.gd[t - 1], m1));
      for (let j = 2; j <= msp.columns; j++) {
        const mij = row.vector[j - 1]!;
        if (mij === 0n) continue;
        const column = g1Mul(
          g1Product(L_INDICES.map((l) => g1Pow(hashColumn(j, l, t), divMod(Br[l - 1], at)))),
          g1Pow(msk.g, divMod(sigmaPrime.get(j)!, at)),
        );
        acc = g1Mul(acc, g1Pow(column, mij));
      }
      return acc;
    });
    let third = g1Mul(g1Pow(g1Inv(msk.g), si), g1Pow(msk.gd[2], m1));
    for (let j = 2; j <= msp.columns; j++) {
      const mij = row.vector[j - 1]!;
      if (mij === 0n) continue;
      third = g1Mul(third, g1Pow(g1Inv(msk.g), mulMod(sigmaPrime.get(j)!, mij)));
    }
    rows.set(row.index, [parts[0], parts[1], third]);
  }
  return { key: { policy, msp, sk0, rows }, witness: { r1, r2, Br, sigma, sigmaPrime } };
}

// [extension] point: an ETSI TS 103 532 clause 4.5-style CCA transform
// (derandomised encryption plus re-encryption check on decryption) would wrap
// kpEncrypt/kpDecrypt here. Not built: every KEM in this lab is CPA only.
// [extension] point: CP-WATERS-KEM (ETSI clause 4.2.2) would complete the
// standard's four KEMs beside CP-FAME, KP-FAME and KP-GSPW. Not built.
export function kpEncrypt(
  pk: PublicKey,
  labels: readonly string[],
  message: GTElement,
  rng: RandomSource,
  nonce: string,
): { ciphertext: KpCiphertext; witness: KpCiphertextWitness } {
  const unique = [...new Set(labels)];
  if (unique.length === 0) throw new RangeError('a KP ciphertext needs at least one attribute');
  const tag = `@kpct:${nonce}`;
  const s1 = rng.scalar(`s1${tag}`);
  const s2 = rng.scalar(`s2${tag}`);
  const s: readonly [bigint, bigint] = [s1, s2];
  const ct0: readonly [G2Point, G2Point, G2Point] = [g2Pow(pk.H1, s1), g2Pow(pk.H2, s2), g2Pow(pk.h, addMod(s1, s2))];
  const ct = new Map<string, G1Triple>();
  for (const y of unique) {
    const triple = L_INDICES.map((l) => g1Mul(g1Pow(hashAttribute(y, l, 1), s[0]), g1Pow(hashAttribute(y, l, 2), s[1])));
    ct.set(y, [triple[0], triple[1], triple[2]] as G1Triple);
  }
  const ctPrime = gtMul(gtMul(gtPow(pk.T1, s1), gtPow(pk.T2, s2)), message);
  return { ciphertext: { labels: unique, ct0, ct, ctPrime }, witness: { s1, s2, encapsulated: message } };
}

export type KpDecryptResult =
  | { readonly ok: true; readonly recovered: GTElement; readonly reconstruction: Reconstruction }
  | {
      readonly ok: false;
      readonly code: 'POLICY_UNSATISFIED';
      readonly reconstruction: Reconstruction;
      /** ATTR_MISSING / THRESHOLD_NOT_MET, naming rows, as the CP verdicts do. */
      readonly detail: string;
    };

/** Decrypt: FAME's equations with the roles of key and ciphertext swapped. */
export function kpDecrypt(ct: KpCiphertext, key: KpKey): KpDecryptResult {
  const held = new Set(ct.labels);
  const rec = reconstruct(key.policy, key.msp, held);
  if (!rec.satisfied) {
    const missing = key.msp.rows.filter((r) => !held.has(r.label));
    const gate = [...rec.status.values()].find((s) => !s.satisfied && s.reason === 'THRESHOLD_NOT_MET');
    const parts: string[] = [];
    if (gate && !gate.satisfied && gate.reason === 'THRESHOLD_NOT_MET') {
      parts.push(`THRESHOLD_NOT_MET: a gate needed ${gate.need} satisfied inputs and had ${gate.have}`);
    }
    if (missing.length > 0) parts.push(`ATTR_MISSING: ${missing.map((r) => `row ${r.index} wants ${r.label}`).join(', ')}`);
    return { ok: false, code: 'POLICY_UNSATISFIED', reconstruction: rec, detail: parts.join(' \u00b7 ') };
  }
  const labelOf = new Map(key.msp.rows.map((r) => [r.index, r.label]));
  const numFactors = L_INDICES.map((l) => {
    const acc = g1Product(
      rec.usedRows.map((i) => g1Pow(ct.ct.get(labelOf.get(i)!)![l - 1], rec.coefficients.get(i)!)),
    );
    return pairing(acc, key.sk0[l - 1]);
  });
  const num = gtMul(ct.ctPrime, gtProduct(numFactors));
  const denFactors = L_INDICES.map((l) => {
    const parts = rec.usedRows.map((i) => {
      const row = key.rows.get(i);
      /* c8 ignore next -- every MSP row has a key component by construction */
      if (!row) return G1_IDENTITY;
      return g1Pow(row[l - 1], rec.coefficients.get(i)!);
    });
    return pairing(g1Product(parts), ct.ct0[l - 1]);
  });
  return { ok: true, recovered: gtDiv(num, gtProduct(denFactors)), reconstruction: rec };
}

/* -------------------------------------------------------------------------- */
/* Collusion: a spliced key, and its leftover predicted by a second route      */
/* -------------------------------------------------------------------------- */

/**
 * A key that claims `policy` with sk0 from one holder and each row's triple
 * taken from whichever holder's key has a row with the same label and vector.
 * It passes the policy check by construction; whether it authenticates is the
 * question.
 */
export interface SplicedKey {
  readonly key: KpKey;
  /** Row index of the spliced key -> which donor supplied it. */
  readonly donorOfRow: ReadonlyMap<number, string>;
}

export function spliceKey(
  policy: PolicyNode,
  base: { holder: string; key: KpKey },
  donors: readonly { holder: string; key: KpKey }[],
): SplicedKey {
  const msp = policyToMsp(policy);
  const rows = new Map<number, G1Triple>();
  const donorOfRow = new Map<number, string>();
  for (const row of msp.rows) {
    const same = (r: { label: string; vector: readonly bigint[] }) =>
      r.label === row.label && r.vector.length >= row.vector.length && r.vector.every((v, i) => mod(v) === mod(row.vector[i] ?? 0n));
    const source = [base, ...donors].find((d) => d.key.msp.rows.some(same));
    if (!source) throw new RangeError(`no holder has a row ${row.label} with vector (${row.vector.join(', ')})`);
    const donorRow = source.key.msp.rows.find(same)!;
    rows.set(row.index, source.key.rows.get(donorRow.index)!);
    donorOfRow.set(row.index, source.holder);
  }
  return { key: { policy, msp, sk0: base.key.sk0, rows }, donorOfRow };
}

/**
 * recovered / message, predicted from the r and s values alone (never calls
 * kpDecrypt). Working the exponents of Figure B.1 through, the sigma_i and
 * sigma'_j terms cancel row by row and the d terms give exactly T1^s1 T2^s2,
 * so what is left is
 *
 *   prod_{i,l,t} e(H(pi(i) l t), h)^(gamma_i s_t (Br^base_l - Br^o(i)_l))
 *   * prod_{j>=2,l,t} e(H(0 j l t), h)^(-s_t sum_i gamma_i M_ij Br^o(i)_l)
 *
 * where o(i) owns row i. For a coherent key both products are 1.
 */
export function kpPredictedResidual(
  key: KpKey,
  rec: Reconstruction,
  baseBr: readonly [bigint, bigint, bigint],
  brOfRow: (rowIndex: number) => readonly [bigint, bigint, bigint],
  ctWitness: KpCiphertextWitness,
): GTElement {
  const s: readonly [bigint, bigint] = [ctWitness.s1, ctWitness.s2];
  const rowByIndex = new Map(key.msp.rows.map((r) => [r.index, r]));
  const factors: GTElement[] = [];
  for (const i of rec.usedRows) {
    const gamma = rec.coefficients.get(i)!;
    const br = brOfRow(i);
    const label = rowByIndex.get(i)!.label;
    for (const l of L_INDICES) {
      const delta = mod(baseBr[l - 1] - br[l - 1]);
      if (delta === 0n) continue;
      for (const t of T_INDICES) factors.push(gtPow(pairing(hashAttribute(label, l, t), g2), mulMod(mulMod(gamma, s[t - 1]), delta)));
    }
  }
  for (let j = 2; j <= key.msp.columns; j++) {
    for (const l of L_INDICES) {
      let sum = 0n;
      for (const i of rec.usedRows) {
        const mij = rowByIndex.get(i)!.vector[j - 1]!;
        sum = addMod(sum, mulMod(mulMod(rec.coefficients.get(i)!, mij), brOfRow(i)[l - 1]));
      }
      if (sum === 0n) continue;
      for (const t of T_INDICES) factors.push(gtPow(pairing(hashColumn(j, l, t), g2), mod(-mulMod(s[t - 1], sum))));
    }
  }
  return gtProduct(factors);
}
