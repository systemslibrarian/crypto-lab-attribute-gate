import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { READING_DATA, readingSectionMarkup } from './reading';

const expected = [
  ['EP2017-0807', '10.1145/3133956.3134014'],
  ['CL328', '10.1145/3658644.3670321'],
  ['EP2015-0016', '10.1007/978-3-662-47854-7_19'],
  ['EP2013-0762', '10.1016/j.tcs.2016.12.027'],
  ['CL19554', '10.1109/SP.2007.11'],
  ['CL433', '10.1007/11426639_27'],
  ['CL305', '10.1145/1180405.1180418'],
  ['ETSI-TS-103532', 'https://www.etsi.org/deliver/etsi_ts/103500_103599/103532/01.02.01_60/ts_103532v010201p.pdf'],
  ['ETSI-TS-103458', 'https://www.etsi.org/deliver/etsi_ts/103400_103499/103458/01.01.01_60/ts_103458v010101p.pdf'],
  ['NIST-SP-800-162', '10.6028/NIST.SP.800-162'],
] as const;

describe('Further reading data', () => {
  it('pins the ten reviewed sources and verified identifiers in order', () => {
    const papers = Object.values(READING_DATA.papers);
    expect(papers).toHaveLength(expected.length);
    expect(papers.map((paper) => [paper.library, 'doi' in paper ? paper.doi : paper.url])).toEqual(expected);
    expect(papers.slice(0, 5).every((paper) => paper.checkedUtc === '2026-12-13')).toBe(true);
    expect(papers.slice(5).every((paper) => paper.checkedUtc === '2026-12-17')).toBe(true);
  });

  it('names only existing exhibit ids and keeps decimal DOI fractions out of note prose', () => {
    const source = [
      readFileSync(new URL('./ui/app.ts', import.meta.url), 'utf8'),
      readFileSync(new URL('./ui/fabesa.ts', import.meta.url), 'utf8'),
      readFileSync(new URL('./ui/rw15.ts', import.meta.url), 'utf8'),
      readFileSync(new URL('./ui/revocation.ts', import.meta.url), 'utf8'),
      readFileSync(new URL('./ui/kp.ts', import.meta.url), 'utf8'),
      readFileSync(new URL('./ui/origins.ts', import.meta.url), 'utf8'),
      readFileSync(new URL('./ui/standards.ts', import.meta.url), 'utf8'),
      readFileSync(new URL('./main.ts', import.meta.url), 'utf8'),
    ].join('\n');
    for (const [id, entries] of Object.entries(READING_DATA.exhibits)) {
      expect(source.includes(`id: '${id}'`) || source.includes(`.id = '${id}'`)).toBe(true);
      for (const entry of entries) expect(entry.why).not.toMatch(/\d+\.\d+/);
    }
  });

  it('renders visible DOI text exactly matching every DOI href, and labels the no-DOI standards', () => {
    const markup = readingSectionMarkup();
    expect(markup).toContain('Further reading');
    for (const paper of Object.values(READING_DATA.papers)) {
      if ('doi' in paper) expect(markup).toContain(`href="https://doi.org/${paper.doi}">doi:${paper.doi}</a>`);
      else expect(markup).toContain(`href="${paper.url}">Official source (no DOI)</a>`);
    }
  });
});
