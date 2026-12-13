import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import fixture from '../python/fixtures/selectors.json';
import { createAttributeChallenge } from './attribute-challenge';
import { seededRandom } from './fame/rand';
import { PYTHON_STARTER, PYTHON_STRONGEST_SPLICE } from './student-challenge';

describe('Attribute Gate collusion Challenge', () => {
  it('keeps the browser starter and solution identical to the downloadable kit', () => {
    expect(PYTHON_STARTER).toBe(readFileSync(new URL('../python/starters/build_input.py', import.meta.url), 'utf8'));
    expect(PYTHON_STRONGEST_SPLICE).toBe(readFileSync(new URL('../python/solutions/strongest_splice.py', import.meta.url), 'utf8'));
  });

  it('independently reproduces every selector fixture with real BLS12-381 FAME', async () => {
    for (const expected of fixture.outcomes) {
      const game = await createAttributeChallenge(seededRandom(fixture.seed));
      const selectors = game.parseResult(Uint8Array.from(expected.selectors));
      const outcome = await game.finish(selectors);
      expect(outcome.won).toBe(expected.authenticated);
      expect(outcome.record).toEqual({
        selectors: expected.selectors,
        decryption_ran: expected.decryption_ran,
        authenticated: expected.authenticated,
      });
    }
  });

  it('runs both strongest splices through decryption and rejects their tags', async () => {
    for (const selectors of [Uint8Array.of(0, 0, 1), Uint8Array.of(1, 0, 1)]) {
      const game = await createAttributeChallenge(seededRandom('strongest-splices'));
      await expect(game.finish(game.parseResult(selectors))).resolves.toMatchObject({
        won: false,
        title: 'Collusion splice rejected',
        record: { decryption_ran: true, authenticated: false },
      });
    }
  });

  it('refuses a missing selected component before decryption', async () => {
    const game = await createAttributeChallenge(seededRandom('missing-component'));
    await expect(game.finish(game.parseResult(Uint8Array.of(0, 0, 0)))).resolves.toMatchObject({
      won: false,
      title: 'Selected component is absent',
      record: { decryption_ran: false, authenticated: false },
    });
  });

  it('rejects wrong return types, lengths and selector values by actual cause', async () => {
    const game = await createAttributeChallenge(seededRandom('validation'));
    expect(() => game.parseResult('text')).toThrow('must return bytes');
    expect(() => game.parseResult(Array(3).fill(0))).toThrow('must return bytes');
    expect(() => game.parseResult(Uint8Array.of(0, 1))).toThrow('exactly 3 bytes');
    expect(() => game.parseResult(Uint8Array.of(0, 0, 2))).toThrow('byte 2 must be 0 or 1');
  });
});
