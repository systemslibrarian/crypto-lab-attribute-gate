/**
 * The origins of ABE, in executable form:
 *
 *  - GPSW (Goyal, Pandey, Sahai, Waters, CCS 2006) §4.2: key-policy ABE with
 *    access trees of threshold gates, small universe.
 *  - Sahai-Waters Fuzzy IBE (EUROCRYPT 2005) §4.1: the single-gate case, a
 *    d-of-|omega| threshold over the identity's attributes.
 *  - Sahai-Waters §3's "key per attribute" strawman, as a visibly broken mode.
 *
 *   Setup    t_i random for every attribute i of the universe U, y random.
 *            PK = (T_i = g^t_i for i in U, Y = e(g, h)^y);  MK = (t_i, y).
 *   KeyGen   one polynomial q_x per tree node, degree k_x - 1, top-down:
 *            q_root(0) = y, q_x(0) = q_parent(x)(index(x)); the other
 *            coefficients random. Leaf x with attribute i: D_x = h^(q_x(0)/t_i).
 *   Encrypt  s random; E' = M * Y^s; E_i = T_i^s for every i in gamma.
 *   Decrypt  DecryptNode: a leaf gives e(E_i, D_x) = e(g, h)^(s q_x(0)); a gate
 *            with k satisfied children interpolates at 0; the root gives Y^s.
 *
 * Type-3 placement. Every ciphertext element E_i is paired only with a key
 * element D_x, never with another ciphertext or key element, so the split is
 * clean: T_i, E_i in G1, D_x in G2, Y in GT. This is the asymmetric placement
 * FAME's authors used for their GPSW benchmark (FAME Appendix F) and the one
 * ETSI TS 103 532 clause 4.2.4 standardises (in its MSP form). Both papers
 * prove selective security in SYMMETRIC groups; this lab does not carry either
 * proof over to this placement.
 *
 * Small universe. Every attribute that can ever appear in a ciphertext must be
 * in U at setup (ETSI TS 103 532 clause 4.2.4.1 says the same), and the public
 * key holds one G1 element per attribute. Encrypting outside U is refused.
 */
import {
  addMod,
  divMod,
  g1,
  g1Pow,
  g2,
  g2Pow,
  gtDiv,
  gtMul,
  gtPow,
  gtProduct,
  mulMod,
  pairing,
  type G1Point,
  type G2Point,
  type GTElement,
} from '../fame/bls';
import { lagrangeAtZero } from '../fame/msp';
import type { RandomSource } from '../fame/rand';

/* -------------------------------------------------------------------------- */
/* Trees                                                                      */
/* -------------------------------------------------------------------------- */

export type GpswNode =
  | { readonly kind: 'leaf'; readonly attribute: string }
  | {
      readonly kind: 'gate';
      readonly k: number;
      readonly children: readonly GpswNode[];
      /** index(x) for each child; default 1..num. Must be distinct and non-zero. */
      readonly indexes?: readonly number[];
    };

export class GpswError extends Error {
  constructor(
    readonly code:
      | 'MALFORMED_POLICY'
      | 'INDEX_REPEATED'
      | 'ATTR_OUTSIDE_UNIVERSE'
      | 'THRESHOLD_TOO_LARGE'
      | 'EMPTY_IDENTITY'
      | 'ZERO_THRESHOLD',
    message: string,
  ) {
    super(`${code}: ${message}`);
  }
}

export const leaf = (attribute: string): GpswNode => ({ kind: 'leaf', attribute });
export const gate = (k: number, children: GpswNode[], indexes?: number[]): GpswNode =>
  indexes ? { kind: 'gate', k, children, indexes } : { kind: 'gate', k, children };

export function indexesOf(node: Extract<GpswNode, { kind: 'gate' }>): readonly number[] {
  return node.indexes ?? node.children.map((_, i) => i + 1);
}

export function validateTree(root: GpswNode): void {
  const walk = (n: GpswNode): void => {
    if (n.kind === 'leaf') {
      if (n.attribute.length === 0) throw new GpswError('MALFORMED_POLICY', 'a leaf has no attribute');
      return;
    }
    const num = n.children.length;
    if (num === 0) throw new GpswError('MALFORMED_POLICY', 'a gate has no children');
    if (!Number.isInteger(n.k) || n.k < 1 || n.k > num) {
      throw new GpswError('MALFORMED_POLICY', `a threshold gate needs 1 <= k <= num; got k = ${n.k}, num = ${num}`);
    }
    const idx = indexesOf(n);
    if (idx.length !== num) throw new GpswError('MALFORMED_POLICY', 'one index per child');
    if (idx.some((v) => !Number.isInteger(v) || v <= 0)) throw new GpswError('MALFORMED_POLICY', 'indexes must be positive integers');
    if (new Set(idx).size !== idx.length) {
      throw new GpswError('INDEX_REPEATED', `index(x) repeats under one gate (${idx.join(', ')}); GPSW needs distinct indexes`);
    }
    n.children.forEach(walk);
  };
  walk(root);
}

export function satisfies(root: GpswNode, attrs: ReadonlySet<string>): boolean {
  if (root.kind === 'leaf') return attrs.has(root.attribute);
  return root.children.filter((c) => satisfies(c, attrs)).length >= root.k;
}

export function leavesOf(root: GpswNode): string[] {
  return root.kind === 'leaf' ? [root.attribute] : root.children.flatMap(leavesOf);
}

export function formatTree(root: GpswNode): string {
  if (root.kind === 'leaf') return root.attribute;
  const inner = root.children.map(formatTree).join(', ');
  const n = root.children.length;
  if (root.k === n && n > 1) return `(${root.children.map(formatTree).join(' AND ')})`;
  if (root.k === 1 && n > 1) return `(${root.children.map(formatTree).join(' OR ')})`;
  return `${root.k}-of-(${inner})`;
}

/* -------------------------------------------------------------------------- */
/* Setup                                                                      */
/* -------------------------------------------------------------------------- */

export interface GpswPublicKey {
  readonly universe: readonly string[];
  readonly T: ReadonlyMap<string, G1Point>;
  readonly Y: GTElement;
}

export interface GpswMaster {
  readonly pk: GpswPublicKey;
  readonly t: ReadonlyMap<string, bigint>;
  readonly y: bigint;
  /**
   * The strawman's single global polynomial (coefficients a_1..a_{d-1} with
   * q*(0) = y), drawn once at setup. Only the broken "key per attribute" mode
   * reads it; the real KeyGen never does.
   */
  readonly strawman: readonly bigint[];
}

export function gpswSetup(universe: readonly string[], rng: RandomSource, strawmanDegree = 8): GpswMaster {
  if (universe.length === 0) throw new GpswError('MALFORMED_POLICY', 'the universe is empty');
  if (new Set(universe).size !== universe.length) throw new GpswError('MALFORMED_POLICY', 'the universe repeats an attribute');
  const t = new Map<string, bigint>();
  const T = new Map<string, G1Point>();
  for (const a of universe) {
    const ti = rng.nonZeroScalar(`gpsw:t:${a}`);
    t.set(a, ti);
    T.set(a, g1Pow(g1, ti));
  }
  const y = rng.scalar('gpsw:y');
  const strawman = Array.from({ length: strawmanDegree }, (_, i) => rng.scalar(`gpsw:strawman:c${i + 1}`));
  return { pk: { universe: [...universe], T, Y: gtPow(pairing(g1, g2), y) }, t, y, strawman };
}

/* -------------------------------------------------------------------------- */
/* KeyGen                                                                     */
/* -------------------------------------------------------------------------- */

export interface LeafKey {
  /** Path from the root, e.g. "0.2.1". */
  readonly path: string;
  readonly attribute: string;
  readonly D: G2Point;
}

export interface GpswKey {
  readonly tree: GpswNode;
  readonly leaves: readonly LeafKey[];
}

/** Witness: q_x(0) for every node path, and each gate's polynomial. Demo only. */
export interface GpswKeyWitness {
  readonly share: ReadonlyMap<string, bigint>;
  readonly polynomial: ReadonlyMap<string, readonly bigint[]>;
}

export function evalPoly(coeffs: readonly bigint[], x: bigint): bigint {
  let acc = 0n;
  for (let i = coeffs.length - 1; i >= 0; i--) acc = addMod(mulMod(acc, x), coeffs[i]!);
  return acc;
}

/**
 * KeyGen. `polynomialFor` exists so the strawman can reuse the traversal with
 * its single global polynomial; the real scheme always draws fresh ones.
 */
function shareTree(
  master: GpswMaster,
  tree: GpswNode,
  polynomialFor: (path: string, value: bigint, k: number) => bigint[],
): { key: GpswKey; witness: GpswKeyWitness } {
  validateTree(tree);
  const leaves: LeafKey[] = [];
  const share = new Map<string, bigint>();
  const polynomial = new Map<string, readonly bigint[]>();
  const walk = (node: GpswNode, value: bigint, path: string): void => {
    share.set(path, value);
    if (node.kind === 'leaf') {
      const ti = master.t.get(node.attribute);
      if (ti === undefined) throw new GpswError('ATTR_OUTSIDE_UNIVERSE', `"${node.attribute}" is not in the universe fixed at setup`);
      leaves.push({ path, attribute: node.attribute, D: g2Pow(g2, divMod(value, ti)) });
      return;
    }
    const coeffs = polynomialFor(path, value, node.k);
    polynomial.set(path, coeffs);
    const idx = indexesOf(node);
    node.children.forEach((child, i) => walk(child, evalPoly(coeffs, BigInt(idx[i]!)), `${path}.${i + 1}`));
  };
  walk(tree, master.y, '0');
  return { key: { tree, leaves }, witness: { share, polynomial } };
}

export function gpswKeygen(master: GpswMaster, tree: GpswNode, rng: RandomSource, nonce: string) {
  return shareTree(master, tree, (path, value, k) => [
    value,
    ...Array.from({ length: k - 1 }, (_, m) => rng.scalar(`gpsw:key:${nonce}:${path}:c${m + 1}`)),
  ]);
}

/* -------------------------------------------------------------------------- */
/* Fuzzy IBE (Sahai-Waters §4.1) and the strawman                             */
/* -------------------------------------------------------------------------- */

/** The universe position of an attribute, 1-based: Sahai-Waters evaluate q at i. */
export function universeIndex(pk: GpswPublicKey, attribute: string): number {
  const i = pk.universe.indexOf(attribute);
  if (i === -1) throw new GpswError('ATTR_OUTSIDE_UNIVERSE', `"${attribute}" is not in the universe fixed at setup`);
  return i + 1;
}

/** Fuzzy IBE identity omega with threshold d, as a one-gate tree indexed by universe position. */
export function fuzzyTree(pk: GpswPublicKey, omega: readonly string[], d: number): GpswNode {
  if (omega.length === 0) throw new GpswError('EMPTY_IDENTITY', 'the identity has no attributes');
  if (!Number.isInteger(d) || d < 1) throw new GpswError('ZERO_THRESHOLD', `d must be at least 1; got ${d}`);
  if (d > omega.length) throw new GpswError('THRESHOLD_TOO_LARGE', `d = ${d} is larger than |omega| = ${omega.length}`);
  const unique = [...new Set(omega)];
  return gate(d, unique.map(leaf), unique.map((a) => universeIndex(pk, a)));
}

export function fuzzyKeygen(master: GpswMaster, omega: readonly string[], d: number, rng: RandomSource, nonce: string) {
  return gpswKeygen(master, fuzzyTree(master.pk, omega, d), rng, nonce);
}

/**
 * DELIBERATELY BROKEN: "key per attribute" (Sahai-Waters §3). Every user's
 * component for attribute i is the same value, because it comes from one
 * global polynomial fixed at setup rather than a fresh polynomial per user.
 * Two users' components can then be pooled. Never the default.
 */
export function strawmanKeygen(master: GpswMaster, omega: readonly string[], d: number) {
  if (d - 1 > master.strawman.length) throw new GpswError('THRESHOLD_TOO_LARGE', `the strawman supports d <= ${master.strawman.length + 1}`);
  return shareTree(master, fuzzyTree(master.pk, omega, d), (_path, value, k) => [value, ...master.strawman.slice(0, k - 1)]);
}

/** Pool two keys' leaf components for a fuzzy (single-gate) identity. */
export function poolFuzzyKeys(pk: GpswPublicKey, a: GpswKey, b: GpswKey, d: number): GpswKey {
  const byAttr = new Map<string, LeafKey>();
  for (const l of [...a.leaves, ...b.leaves]) if (!byAttr.has(l.attribute)) byAttr.set(l.attribute, l);
  const attrs = [...byAttr.keys()];
  const tree = gate(d, attrs.map(leaf), attrs.map((x) => universeIndex(pk, x)));
  return { tree, leaves: attrs.map((x, i) => ({ ...byAttr.get(x)!, path: `0.${i + 1}` })) };
}

/* -------------------------------------------------------------------------- */
/* Encrypt / Decrypt                                                          */
/* -------------------------------------------------------------------------- */

export interface GpswCiphertext {
  readonly gamma: readonly string[];
  readonly Eprime: GTElement;
  readonly E: ReadonlyMap<string, G1Point>;
}

// [extension] point: GPSW §6 key delegation, where a key holder derives a
// strictly more restrictive key from their own without the authority. Not
// built; the leaf/gate layout above is what it would re-randomise.

export function gpswEncrypt(pk: GpswPublicKey, gamma: readonly string[], message: GTElement, rng: RandomSource, nonce: string) {
  const unique = [...new Set(gamma)];
  if (unique.length === 0) throw new GpswError('EMPTY_IDENTITY', 'a ciphertext needs at least one attribute');
  for (const a of unique) {
    if (!pk.T.has(a)) {
      throw new GpswError('ATTR_OUTSIDE_UNIVERSE', `"${a}" is outside the small universe fixed at setup (ETSI TS 103 532 clause 4.2.4.1)`);
    }
  }
  const s = rng.scalar(`gpsw:s:${nonce}`);
  const E = new Map(unique.map((a) => [a, g1Pow(pk.T.get(a)!, s)] as const));
  return { ciphertext: { gamma: unique, Eprime: gtMul(message, gtPow(pk.Y, s)), E }, s };
}

export type GpswDecryptResult =
  | { readonly ok: true; readonly recovered: GTElement; readonly Ys: GTElement; readonly pairings: number }
  | { readonly ok: false; readonly code: 'POLICY_UNSATISFIED'; readonly detail: string };

/**
 * DecryptNode, bottom-up. At each gate the satisfied children with the
 * smallest indexes are used (any k of them give the same value). `choose` lets
 * a caller pick a specific subset at the root, for the two-subsets comparison.
 */
export function gpswDecrypt(
  ct: GpswCiphertext,
  key: GpswKey,
  choose?: (satisfied: readonly number[]) => readonly number[],
): GpswDecryptResult {
  const leafByPath = new Map(key.leaves.map((l) => [l.path, l]));
  let pairings = 0;
  let shortfall = '';
  const node = (n: GpswNode, path: string, isRoot: boolean): GTElement | null => {
    if (n.kind === 'leaf') {
      const E = ct.E.get(n.attribute);
      if (!E) return null;
      const lk = leafByPath.get(path);
      if (!lk) return null;
      pairings += 1;
      return pairing(E, lk.D);
    }
    const idx = indexesOf(n);
    const results = n.children.map((c, i) => ({ index: idx[i]!, value: node(c, `${path}.${i + 1}`, false) }));
    const ok = results.filter((r) => r.value !== null);
    if (ok.length < n.k) {
      if (!shortfall) shortfall = `THRESHOLD_NOT_MET: a ${n.k}-of-${n.children.length} gate had ${ok.length} satisfied inputs`;
      return null;
    }
    let pick = [...ok].sort((p, q) => p.index - q.index).slice(0, n.k).map((r) => r.index);
    if (isRoot && choose) pick = [...choose(ok.map((r) => r.index))];
    const lambda = lagrangeAtZero(pick);
    return gtProduct(pick.map((ix, j) => gtPow(ok.find((r) => r.index === ix)!.value!, lambda[j]!)));
  };
  const Ys = node(key.tree, '0', true);
  if (Ys === null) return { ok: false, code: 'POLICY_UNSATISFIED', detail: shortfall || 'ATTR_MISSING: no leaf attribute is in the ciphertext' };
  return { ok: true, recovered: gtDiv(ct.Eprime, Ys), Ys, pairings };
}

/** Interpolate scalar shares at 0 (the exponent view of a pooled key). */
export function interpolateAtZero(points: readonly { x: number; y: bigint }[]): bigint {
  const lambda = lagrangeAtZero(points.map((p) => p.x));
  return points.reduce((acc, p, i) => addMod(acc, mulMod(lambda[i]!, p.y)), 0n);
}

/** Public-key size, counted from the object. */
export function gpswPublicKeyCount(pk: GpswPublicKey): { g1: number; gt: number } {
  return { g1: pk.T.size, gt: 1 };
}

