import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { gtDiv, gtEquals } from '../fame/bls';
import { keygen, decrypt, encrypt, randomGT, setup } from '../fame/fame';
import * as fame from '../fame/fame';
import { policyToMsp } from '../fame/msp';
import { AttributeRegistry, assertInjective } from '../fame/oneuse';
import { and, attr, or, threshold, type PolicyNode } from '../fame/policy';
import { seededRandom } from '../fame/rand';
import { decide } from '../abac/pdp';
import { expandLabels, kpDecrypt, kpEncrypt, kpKeygen, kpPredictedResidual, spliceKey } from './kpfame';

const rng = seededRandom('kpfame-tests');
const auth = setup(rng);

/**
 * Invariant 2's fixture table, written by hand from the policy semantics:
 * (policy, record attributes, should it open?). It includes a threshold gate
 * and a policy that repeats an attribute.
 */
const TABLE: [string, () => PolicyNode, string[], boolean][] = [
  ['X AND Y', () => and([attr('X', 'a'), attr('Y', 'b')], 'r'), ['X', 'Y'], true],
  ['X AND Y', () => and([attr('X', 'a'), attr('Y', 'b')], 'r'), ['X', 'Z'], false],
  ['X OR Y', () => or([attr('X', 'a'), attr('Y', 'b')], 'r'), ['Y'], true],
  ['X OR Y', () => or([attr('X', 'a'), attr('Y', 'b')], 'r'), ['Z'], false],
  ['2-of-(A, B, C)', () => threshold(2, [attr('A', 'a'), attr('B', 'b'), attr('C', 'c')], 'r'), ['A', 'C'], true],
  ['2-of-(A, B, C)', () => threshold(2, [attr('A', 'a'), attr('B', 'b'), attr('C', 'c')], 'r'), ['B'], false],
  [
    '(Doctor AND Cardio) OR (Doctor AND ER)',
    () => or([and([attr('Doctor', 'a'), attr('Cardio', 'b')], 'g1'), and([attr('Doctor', 'c'), attr('ER', 'd')], 'g2')], 'r'),
    ['Doctor', 'ER'],
    true,
  ],
  [
    '(Doctor AND Cardio) OR (Doctor AND ER)',
    () => or([and([attr('Doctor', 'a'), attr('Cardio', 'b')], 'g1'), and([attr('Doctor', 'c'), attr('ER', 'd')], 'g2')], 'r'),
    ['Cardio', 'ER'],
    false,
  ],
];
const COPIES = 2; // the universe-wide k: enough for every repeated attribute above

describe('invariant 1: one authority, two modes', () => {
  it('the same setup() object issues a CP key and a KP key; both decrypt their own ciphertexts', () => {
    const calls: string[] = [];
    const spy = new Proxy(rng, { get: (t, p) => (p === 'nonZeroScalar' ? (l: string) => (calls.push(l), t.nonZeroScalar(l)) : Reflect.get(t, p)) });
    const policy = and([attr('X', 'a'), attr('Y', 'b')], 'r');
    const kp = kpKeygen(auth.msk, policy, spy, 'one-authority');
    const { element: m } = randomGT(rng, 'one-authority');
    const { ciphertext } = kpEncrypt(auth.pk, expandLabels(['X', 'Y'], 1), m, spy, 'one-authority');
    const kpOut = kpDecrypt(ciphertext, kp.key);
    expect(kpOut.ok && gtEquals(kpOut.recovered, m)).toBe(true);
    // Setup draws a1, a2, b1, b2 with nonZeroScalar; the KP path never does.
    expect(calls).toEqual([]);
    const msp = policyToMsp(policy);
    const cp = keygen(auth.msk, ['X:1', 'Y:1'], rng, 'one-authority-cp');
    const cpCt = encrypt(auth.pk, policy, msp, m, rng, 'one-authority-cp');
    const cpOut = decrypt(cpCt.ciphertext, cp.key);
    expect(cpOut.ok && gtEquals(cpOut.recovered, m)).toBe(true);
    expect(typeof fame.setup).toBe('function');
    // And at source level: the KP module creates no authority of its own.
    const source = readFileSync(new URL('./kpfame.ts', import.meta.url), 'utf8')
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/\/\/.*$/gm, '');
    expect(source).not.toMatch(/\bsetup\(/);
    expect(source).not.toMatch(/import[^;]*\bsetup\b[^;]*from/);
  });
});

describe('invariant 2: KP correctness against the policy, not the code', () => {
  for (const [name, build, attrs, expected] of TABLE) {
    it(`${name} on {${attrs.join(', ')}}: ${expected ? 'opens' : 'stays closed'}, and ABAC and CP-FAME agree`, () => {
      const policy = build();
      const key = kpKeygen(auth.msk, policy, rng, `${name}-${attrs.join('')}`);
      const { element: m } = randomGT(rng, `${name}-${attrs.join('')}`);
      const { ciphertext } = kpEncrypt(auth.pk, expandLabels(attrs, COPIES), m, rng, `${name}-${attrs.join('')}`);
      const out = kpDecrypt(ciphertext, key.key);
      expect(out.ok && gtEquals(out.recovered, m)).toBe(expected);
      if (!expected) expect(out.ok).toBe(false);
      expect(decide(policy, new Set(attrs)).permit).toBe(expected);
      // CP-FAME with the roles swapped: the policy on the record, the set in the key.
      const cpKey = keygen(auth.msk, expandLabels(attrs, COPIES), rng, `cp-${name}-${attrs.join('')}`);
      const cpCt = encrypt(auth.pk, policy, policyToMsp(policy), m, rng, `cp-${name}-${attrs.join('')}`);
      const cpOut = decrypt(cpCt.ciphertext, cpKey.key);
      expect(cpOut.ok && gtEquals(cpOut.recovered, m)).toBe(expected);
    });
  }
});

describe('invariant 3: KP collusion fails, by a computed term', () => {
  const alice = kpKeygen(auth.msk, and([attr('X', 'a1'), attr('Y', 'a2')], 'a0'), rng, 'alice');
  const bob = kpKeygen(auth.msk, and([attr('Y', 'b1'), attr('Z', 'b2')], 'b0'), rng, 'bob');
  const { element: m } = randomGT(rng, 'collusion');

  it('Alice (X AND Y) and Bob (Y AND Z) each fail on a record labelled {X, Z}', () => {
    const { ciphertext } = kpEncrypt(auth.pk, expandLabels(['X', 'Z'], 1), m, rng, 'xz');
    expect(kpDecrypt(ciphertext, alice.key).ok).toBe(false);
    expect(kpDecrypt(ciphertext, bob.key).ok).toBe(false);
  });

  it('a key spliced from Alice’s X row and Bob’s Z row passes the policy and fails; the leftover matches its prediction', () => {
    const { ciphertext, witness } = kpEncrypt(auth.pk, expandLabels(['X', 'Z'], 1), m, rng, 'xz-splice');
    const sp = spliceKey(and([attr('X', 's1'), attr('Z', 's2')], 's0'), { holder: 'Alice', key: alice.key }, [{ holder: 'Bob', key: bob.key }]);
    expect([...sp.donorOfRow.values()]).toEqual(['Alice', 'Bob']);
    const out = kpDecrypt(ciphertext, sp.key);
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    expect(gtEquals(out.recovered, m)).toBe(false);
    const predicted = kpPredictedResidual(sp.key, out.reconstruction, alice.witness.Br, (i) => (sp.donorOfRow.get(i) === 'Alice' ? alice.witness.Br : bob.witness.Br), witness);
    expect(gtEquals(predicted, gtDiv(out.recovered, m))).toBe(true);
  });

  it('a coherent key for X AND Z leaves exactly 1 by the same formula', () => {
    const carol = kpKeygen(auth.msk, and([attr('X', 'c1'), attr('Z', 'c2')], 'c0'), rng, 'carol');
    const { ciphertext, witness } = kpEncrypt(auth.pk, expandLabels(['X', 'Z'], 1), m, rng, 'xz-carol');
    const out = kpDecrypt(ciphertext, carol.key);
    expect(out.ok && gtEquals(out.recovered, m)).toBe(true);
    if (!out.ok) return;
    const predicted = kpPredictedResidual(carol.key, out.reconstruction, carol.witness.Br, () => carol.witness.Br, witness);
    expect(gtEquals(gtDiv(out.recovered, m), predicted)).toBe(true);
  });

  it('GPSW’s own example: the same two keys on a record labelled {Y} both fail', () => {
    const { ciphertext } = kpEncrypt(auth.pk, expandLabels(['Y'], 1), m, rng, 'y');
    expect(kpDecrypt(ciphertext, alice.key).ok).toBe(false);
    expect(kpDecrypt(ciphertext, bob.key).ok).toBe(false);
  });
});

describe('invariant 4: the one-use cost moves to the ciphertext', () => {
  const policyReusing = (k: number): PolicyNode =>
    or(Array.from({ length: k }, (_, i) => and([attr('Doctor', `d${i}`), attr(`Ward${i + 1}`, `w${i}`)], `g${i}`)), 'r');

  for (const k of [1, 2, 3]) {
    it(`a key policy naming Doctor ${k} time(s): the record labelled Doctor carries exactly ${k} Doctor triples`, () => {
      const policy = policyReusing(k);
      const msp = policyToMsp(policy);
      expect(msp.rows.filter((r) => r.name === 'Doctor').map((r) => r.label)).toEqual(Array.from({ length: k }, (_, i) => `Doctor:${i + 1}`));
      const { element: m } = randomGT(rng, `copies-${k}`);
      const { ciphertext } = kpEncrypt(auth.pk, expandLabels(['Doctor', `Ward${k}`], k), m, rng, `copies-${k}`);
      expect([...ciphertext.ct.keys()].filter((l) => l.startsWith('Doctor:'))).toHaveLength(k);
      const key = kpKeygen(auth.msk, policy, rng, `copies-${k}`);
      const out = kpDecrypt(ciphertext, key.key);
      expect(out.ok && gtEquals(out.recovered, m)).toBe(true);
      // The CP side: the KEY grows instead.
      const registry = new AttributeRegistry();
      registry.observePolicy(policy);
      expect(registry.expand(['Doctor'])).toHaveLength(k);
    });
  }

  it('with fewer copies than the key policy uses, the last branch has nothing to match', () => {
    const policy = policyReusing(2);
    const key = kpKeygen(auth.msk, policy, rng, 'short');
    const { element: m } = randomGT(rng, 'short');
    const { ciphertext } = kpEncrypt(auth.pk, expandLabels(['Doctor', 'Ward2'], 1), m, rng, 'short');
    const out = kpDecrypt(ciphertext, key.key);
    expect(out.ok).toBe(false);
    if (!out.ok) expect(out.detail).toContain('Doctor:2');
  });

  it('without indexed copies, pi is not injective and the existing ATTRIBUTE_REUSED invariant fires', () => {
    expect(() => assertInjective(['Doctor', 'Doctor'])).toThrow(/ATTRIBUTE_REUSED/);
  });
});
