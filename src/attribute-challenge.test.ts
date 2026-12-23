import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';

import fixture from '../python/fixtures/selectors.json';
import { createAttributeChallenge } from './attribute-challenge';
import { secureRandom, seededRandom } from './fame/rand';
import { PYTHON_STARTER, PYTHON_STRONGEST_SPLICE } from './student-challenge';

describe('Attribute Gate collusion Challenge', () => {
  afterEach(() => { vi.restoreAllMocks(); });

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
      const kind = expected.authenticated ? 'opened' : expected.decryption_ran ? 'rejected' : 'absent';
      expect({ title: outcome.title, detail: outcome.detail }).toEqual(fixture.results[kind]);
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

  it('opens the record with a coherent key, and fails once one part comes from the other holder', async () => {
    // Positive control: with both attributes issued to one holder, that holder's
    // own key wins. The same game then refuses keys whose sk0 and sk' come from
    // the other holder, so the global selector really chooses the global parts.
    const cases = [
      { holder: 'bob', selectors: [0, 0, 0], won: true },
      { holder: 'bob', selectors: [1, 0, 0], won: false },
      { holder: 'eve', selectors: [1, 1, 1], won: true },
      { holder: 'eve', selectors: [0, 1, 1], won: false },
    ] as const;
    for (const { holder, selectors, won } of cases) {
      const game = await createAttributeChallenge(seededRandom(`coherent-${holder}`), { coherentHolder: holder });
      await expect(game.finish(game.parseResult(Uint8Array.from(selectors)))).resolves.toMatchObject({
        won,
        ...fixture.results[won ? 'opened' : 'rejected'],
        record: { selectors: [...selectors], decryption_ran: true, authenticated: won },
      });
    }
  });

  it('draws every game secret from the crypto random source by default', async () => {
    const labels: string[] = [];
    for (const method of ['scalar', 'nonZeroScalar', 'bytes'] as const) {
      const original = secureRandom[method].bind(secureRandom) as (label: string, n: number) => never;
      vi.spyOn(secureRandom, method).mockImplementation(((label: string, n: number) => {
        labels.push(label);
        return original(label, n);
      }) as never);
    }
    await createAttributeChallenge(seededRandom('no-secure-draws'));
    expect(labels).toEqual([]);
    await createAttributeChallenge();
    // Setup, both keys, the record key, the ciphertext, the record name and
    // the GCM nonce: each is a fresh draw from crypto.getRandomValues.
    expect(new Set(labels)).toEqual(new Set([
      'a1', 'a2', 'b1', 'b2', 'd1', 'd2', 'd3',
      'r1@challenge-doctor', 'r2@challenge-doctor', 'sigma:Doctor:1@challenge-doctor', 'sigmaPrime@challenge-doctor',
      'r1@challenge-cardiology', 'r2@challenge-cardiology', 'sigma:Cardiology:1@challenge-cardiology', 'sigmaPrime@challenge-cardiology',
      'gt:challenge-record-key', 's1@challenge-ciphertext', 's2@challenge-ciphertext', 'challenge-record', 'challenge-gcm',
    ]));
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
    expect(() => game.parseResult(Uint8Array.of(0, 0, 2))).toThrow('build_input() byte 2 must be 0 or 1 (0 = Bob, 1 = Eve), but it is 2.');
    expect(() => game.parseResult(Uint8Array.of(0, 0, 1, 1))).toThrow('Wrong length: build_input() must be exactly 3 bytes, but you sent 4.');
  });
});
