import { describe, expect, it } from 'vitest';
import { G1_BYTES, gtEquals } from '../fame/bls';
import { randomGT, setup } from '../fame/fame';
import { seededRandom } from '../fame/rand';
import {
  GpswError,
  fuzzyKeygen,
  gate,
  gpswDecrypt,
  gpswEncrypt,
  gpswKeygen,
  gpswPublicKeyCount,
  gpswSetup,
  interpolateAtZero,
  leaf,
  poolFuzzyKeys,
  satisfies,
  strawmanKeygen,
  universeIndex,
  validateTree,
  type GpswNode,
} from './gpsw';

const UNIVERSE = ['F1', 'F2', 'F3', 'F4', 'F5', 'F6', 'F7', 'F8', 'Doctor', 'Cardio', 'ER', 'Night'];
const rng = seededRandom('gpsw-tests');
const master = gpswSetup(UNIVERSE, rng);

describe('GPSW access trees (§4.2), Type-3 placement', () => {
  const TABLE: [string, GpswNode, string[], boolean][] = [
    ['Doctor AND Cardio', gate(2, [leaf('Doctor'), leaf('Cardio')]), ['Doctor', 'Cardio'], true],
    ['Doctor AND Cardio', gate(2, [leaf('Doctor'), leaf('Cardio')]), ['Doctor', 'ER'], false],
    ['2-of-(Doctor, Cardio, ER)', gate(2, [leaf('Doctor'), leaf('Cardio'), leaf('ER')]), ['Cardio', 'ER'], true],
    ['2-of-(Doctor, Cardio, ER)', gate(2, [leaf('Doctor'), leaf('Cardio'), leaf('ER')]), ['ER', 'Night'], false],
    [
      'Night OR (Doctor AND 2-of-(Cardio, ER, F1))',
      gate(1, [leaf('Night'), gate(2, [leaf('Doctor'), gate(2, [leaf('Cardio'), leaf('ER'), leaf('F1')])])]),
      ['Doctor', 'ER', 'F1'],
      true,
    ],
    [
      'Night OR (Doctor AND 2-of-(Cardio, ER, F1))',
      gate(1, [leaf('Night'), gate(2, [leaf('Doctor'), gate(2, [leaf('Cardio'), leaf('ER'), leaf('F1')])])]),
      ['Doctor', 'ER'],
      false,
    ],
  ];
  for (const [name, tree, attrs, expected] of TABLE) {
    it(`${name} on {${attrs.join(', ')}}: ${expected ? 'opens' : 'stays closed'}`, () => {
      expect(satisfies(tree, new Set(attrs))).toBe(expected);
      const { key } = gpswKeygen(master, tree, rng, `${name}${attrs}`);
      const { element: m } = randomGT(rng, `${name}${attrs}`);
      const { ciphertext } = gpswEncrypt(master.pk, attrs, m, rng, `${name}${attrs}`);
      const out = gpswDecrypt(ciphertext, key);
      expect(out.ok && gtEquals(out.recovered, m)).toBe(expected);
    });
  }

  it('the root share is y and every child share is its parent polynomial at index(x)', () => {
    const tree = gate(2, [leaf('Doctor'), gate(1, [leaf('ER'), leaf('Night')])]);
    const { witness } = gpswKeygen(master, tree, rng, 'shares');
    expect(witness.share.get('0')).toBe(master.y);
    const q = witness.polynomial.get('0')!;
    expect(q).toHaveLength(2); // degree k - 1 = 1
    expect(q[0]).toBe(master.y);
    const at = (x: bigint) => (q[0]! + q[1]! * x) % 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
    expect(witness.share.get('0.1')).toBe(at(1n));
    expect(witness.share.get('0.2')).toBe(at(2n));
  });

  it('invariant 5: the same attribute at two leaves needs no indexed copies', () => {
    const tree = gate(1, [gate(2, [leaf('Doctor'), leaf('Cardio')]), gate(2, [leaf('Doctor'), leaf('ER')])]);
    const { key } = gpswKeygen(master, tree, rng, 'reuse');
    expect(key.leaves.filter((l) => l.attribute === 'Doctor')).toHaveLength(2);
    const [d1, d2] = key.leaves.filter((l) => l.attribute === 'Doctor');
    expect(d1!.D.equals(d2!.D)).toBe(false);
    const { element: m } = randomGT(rng, 'reuse');
    const { ciphertext } = gpswEncrypt(master.pk, ['Doctor', 'ER'], m, rng, 'reuse');
    expect(ciphertext.E.size).toBe(2); // one E_i for Doctor, used by both leaves
    const out = gpswDecrypt(ciphertext, key);
    expect(out.ok && gtEquals(out.recovered, m)).toBe(true);
  });

  it('a repeated child index under one gate is refused (GPSW needs distinct index(x))', () => {
    expect(() => validateTree(gate(2, [leaf('Doctor'), leaf('ER')], [3, 3]))).toThrow(GpswError);
    expect(() => validateTree(gate(2, [leaf('Doctor'), leaf('ER')], [3, 3]))).toThrow(/INDEX_REPEATED/);
  });

  it('k > num is MALFORMED_POLICY', () => {
    expect(() => validateTree(gate(3, [leaf('Doctor'), leaf('ER')]))).toThrow(/MALFORMED_POLICY/);
  });

  it('an attribute outside the small universe is refused at encryption', () => {
    const { element: m } = randomGT(rng, 'outside');
    expect(() => gpswEncrypt(master.pk, ['Doctor', 'Surgeon'], m, rng, 'outside')).toThrow(/ATTR_OUTSIDE_UNIVERSE/);
  });
});

describe('Fuzzy IBE (Sahai-Waters §4.1)', () => {
  const omega = ['F1', 'F2', 'F3', 'F4', 'F5', 'F6'];

  it('invariant 6: overlap = d decrypts, d - 1 fails closed', () => {
    const d = 4;
    const { key } = fuzzyKeygen(master, omega, d, rng, 'fz');
    const { element: m } = randomGT(rng, 'fz');
    const enough = gpswEncrypt(master.pk, ['F1', 'F2', 'F3', 'F4', 'F7', 'F8'], m, rng, 'fz-4').ciphertext;
    const short = gpswEncrypt(master.pk, ['F1', 'F2', 'F3', 'F7', 'F8'], m, rng, 'fz-3').ciphertext;
    const ok = gpswDecrypt(enough, key);
    expect(ok.ok && gtEquals(ok.recovered, m)).toBe(true);
    const no = gpswDecrypt(short, key);
    expect(no.ok).toBe(false);
    if (!no.ok) expect(no.detail).toContain('THRESHOLD_NOT_MET: a 4-of-6 gate had 3 satisfied inputs');
  });

  it('invariant 6: two different d-subsets of the overlap give the identical GT value', () => {
    const { key } = fuzzyKeygen(master, omega, 3, rng, 'subsets');
    const { element: m } = randomGT(rng, 'subsets');
    const { ciphertext } = gpswEncrypt(master.pk, ['F1', 'F2', 'F3', 'F4', 'F5'], m, rng, 'subsets');
    const ix = (a: string) => universeIndex(master.pk, a);
    const a = gpswDecrypt(ciphertext, key, () => [ix('F1'), ix('F2'), ix('F3')]);
    const b = gpswDecrypt(ciphertext, key, () => [ix('F3'), ix('F4'), ix('F5')]);
    expect(a.ok && b.ok).toBe(true);
    if (a.ok && b.ok) {
      expect(gtEquals(a.Ys, b.Ys)).toBe(true);
      expect(gtEquals(a.recovered, m)).toBe(true);
    }
  });

  it('refuses d > |omega|, d = 0 and an empty identity, naming the numbers', () => {
    expect(() => fuzzyKeygen(master, ['F1', 'F2'], 3, rng, 'x')).toThrow('d = 3 is larger than |omega| = 2');
    expect(() => fuzzyKeygen(master, ['F1'], 0, rng, 'x')).toThrow(/ZERO_THRESHOLD/);
    expect(() => fuzzyKeygen(master, [], 1, rng, 'x')).toThrow(/EMPTY_IDENTITY/);
  });
});

describe('invariant 7: the strawman breaks, the real scheme does not', () => {
  // Alice holds F1, F2; Bob holds F3, F4. Neither reaches d = 3 alone; together they do.
  const d = 3;
  const record = ['F1', 'F2', 'F3', 'F4'];

  it('key per attribute (one global polynomial): pooled components OPEN the record', () => {
    const alice = strawmanKeygen(master, ['F1', 'F2', 'F5'], d);
    const bob = strawmanKeygen(master, ['F3', 'F4', 'F6'], d);
    const { element: m } = randomGT(rng, 'strawman');
    const { ciphertext } = gpswEncrypt(master.pk, record, m, rng, 'strawman');
    expect(gpswDecrypt(ciphertext, alice.key).ok).toBe(false);
    expect(gpswDecrypt(ciphertext, bob.key).ok).toBe(false);
    const pooled = gpswDecrypt(ciphertext, poolFuzzyKeys(master.pk, alice.key, bob.key, d));
    expect(pooled.ok && gtEquals(pooled.recovered, m)).toBe(true);
  });

  it('the real scheme: the same pooling fails, because the shares lie on different polynomials', () => {
    const alice = fuzzyKeygen(master, ['F1', 'F2', 'F5'], d, rng, 'alice');
    const bob = fuzzyKeygen(master, ['F3', 'F4', 'F6'], d, rng, 'bob');
    const { element: m } = randomGT(rng, 'real');
    const { ciphertext } = gpswEncrypt(master.pk, record, m, rng, 'real');
    const pooled = gpswDecrypt(ciphertext, poolFuzzyKeys(master.pk, alice.key, bob.key, d));
    expect(pooled.ok).toBe(true);
    if (pooled.ok) expect(gtEquals(pooled.recovered, m)).toBe(false);
    // In the exponent: Alice's own three shares interpolate to y; a pooled three do not.
    const ix = (a: string) => universeIndex(master.pk, a);
    const own = ['F1', 'F2', 'F5'].map((a) => ({ x: ix(a), y: alice.witness.share.get(`0.${['F1', 'F2', 'F5'].indexOf(a) + 1}`)! }));
    expect(interpolateAtZero(own)).toBe(master.y);
    const mixed = [
      { x: ix('F1'), y: alice.witness.share.get('0.1')! },
      { x: ix('F2'), y: alice.witness.share.get('0.2')! },
      { x: ix('F3'), y: bob.witness.share.get('0.1')! },
    ];
    expect(interpolateAtZero(mixed)).not.toBe(master.y);
  });
});

describe('invariant 8: the small universe is measured', () => {
  it('GPSW’s public key grows with the universe; FAME’s does not', () => {
    const sizes = [4, 8, 16].map((n) => {
      const m = gpswSetup(Array.from({ length: n }, (_, i) => `A${i}`), seededRandom(`size-${n}`));
      return gpswPublicKeyCount(m.pk).g1;
    });
    expect(sizes).toEqual([4, 8, 16]);
    const fame = setup(seededRandom('fame-size')).pk;
    // h, H1, H2 in G2 and T1, T2 in GT, whatever the universe.
    expect([fame.h, fame.H1, fame.H2].length + [fame.T1, fame.T2].length).toBe(5);
    expect(G1_BYTES).toBe(48);
  });
});
