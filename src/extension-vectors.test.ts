import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { buildGpswVectors, buildKpVectors } from './extension-vectors';

const FILES = [
  ['../vectors/kpfame-vectors.json', buildKpVectors],
  ['../vectors/gpsw-vectors.json', buildGpswVectors],
] as const;

describe('extension vectors', () => {
  for (const [path, build] of FILES) {
    it(`${path.split('/').pop()} regenerates byte for byte from its seed`, () => {
      const url = new URL(path, import.meta.url);
      const fresh = JSON.parse(JSON.stringify(build()));
      if (process.env.UPDATE_VECTORS || !existsSync(url)) writeFileSync(url, `${JSON.stringify(fresh, null, 2)}\n`);
      expect(JSON.parse(readFileSync(url, 'utf8'))).toEqual(fresh);
    });
  }
  it('records the outcomes the papers predict', () => {
    const kp = buildKpVectors().outcomes;
    expect([kp.alice_opens, kp.bob_opens, kp.splice_policy_satisfied, kp.splice_authenticates, kp.carol_authenticates]).toEqual([false, false, true, false, true]);
    const g = buildGpswVectors();
    expect(g.tree.outcomes).toEqual({ 'Doctor,ER,F1': true, 'Doctor,ER': false, Night: true, 'Cardio,ER,F1': false });
    expect(g.fuzzy.outcomes).toEqual({ overlap_4: true, overlap_3: false });
    expect([g.pooling.real_opens, g.pooling.strawman_opens]).toEqual([false, true]);
  });
});
