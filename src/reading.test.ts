import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { READING_DATA, readingSectionMarkup } from './reading';

const expected = [
  ['EP2017-0807', '10.1145/3133956.3134014'],
  ['CL328', '10.1145/3658644.3670321'],
  ['EP2015-0016', '10.1007/978-3-662-47854-7_19'],
  ['EP2013-0762', '10.1016/j.tcs.2016.12.027'],
  ['CL19554', '10.1109/SP.2007.11'],
] as const;

describe('Further reading data', () => {
  it('pins the five reviewed papers and verified DOIs in order', () => {
    const papers = Object.values(READING_DATA.papers);
    expect(papers).toHaveLength(expected.length);
    expect(papers.map((paper) => [paper.library, paper.doi])).toEqual(expected);
    expect(papers.every((paper) => paper.checkedUtc === '2026-12-13')).toBe(true);
  });

  it('names only existing exhibit ids and keeps decimal DOI fractions out of note prose', () => {
    const source = [
      readFileSync(new URL('./ui/app.ts', import.meta.url), 'utf8'),
      readFileSync(new URL('./ui/fabesa.ts', import.meta.url), 'utf8'),
      readFileSync(new URL('./ui/rw15.ts', import.meta.url), 'utf8'),
      readFileSync(new URL('./ui/revocation.ts', import.meta.url), 'utf8'),
      readFileSync(new URL('./main.ts', import.meta.url), 'utf8'),
    ].join('\n');
    for (const [id, entries] of Object.entries(READING_DATA.exhibits)) {
      expect(source.includes(`id: '${id}'`) || source.includes(`.id = '${id}'`)).toBe(true);
      for (const entry of entries) expect(entry.why).not.toMatch(/\d+\.\d+/);
    }
  });

  it('renders visible DOI text exactly matching every DOI href', () => {
    const markup = readingSectionMarkup();
    expect(markup).toContain('Further reading');
    for (const paper of Object.values(READING_DATA.papers)) {
      expect(markup).toContain(`href="https://doi.org/${paper.doi}">doi:${paper.doi}</a>`);
    }
  });
});
