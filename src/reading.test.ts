import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { EXHIBIT_NOTES, READING_LIST } from './reading';

const expected = [
  ['EP2017-0807', '10.1145/3133956.3134014'],
  ['CL328', '10.1145/3658644.3670321'],
  ['EP2015-0016', '10.1007/978-3-662-47854-7_19'],
  ['EP2013-0762', '10.1016/j.tcs.2016.12.027'],
  ['CL19554', '10.1109/SP.2007.11'],
  ['CL433', '10.1007/11426639_27'],
  ['CL305', '10.1145/1180405.1180418'],
  ['EP2020-0460', '10.1007/978-3-030-75539-3_5'],
  ['CL31783', '10.48550/arXiv.2002.07811'],
  ['ARX-1809.06015v2', '10.1109/ACCESS.2019.2953300'],
  ['CL434', '10.1007/s10623-022-01093-5'],
  // The two ETSI standards and the NIST guide have no catalog row.
  [null, 'https://www.etsi.org/deliver/etsi_ts/103500_103599/103532/01.02.01_60/ts_103532v010201p.pdf'],
  [null, 'https://www.etsi.org/deliver/etsi_ts/103400_103499/103458/01.01.01_60/ts_103458v010101p.pdf'],
  [null, '10.6028/NIST.SP.800-162'],
] as const;

const page = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const generatedSection = page.slice(
  page.indexOf('<!-- BEGIN GENERATED FURTHER READING -->'),
  page.indexOf('<!-- END GENERATED FURTHER READING -->'),
);

describe('Further reading data', () => {
  it('pins the fourteen reviewed sources and verified identifiers in order', () => {
    expect(READING_LIST).toHaveLength(expected.length);
    expect(READING_LIST.map((record) => [record.catalogId, record.doi ?? record.officialSource])).toEqual(expected);
    expect(READING_LIST.slice(0, 5).every((record) => record.checkedUtc === '2026-12-13')).toBe(true);
    expect([...READING_LIST.slice(5, 7), ...READING_LIST.slice(11)].every((record) => record.checkedUtc === '2026-12-17')).toBe(true);
    expect(READING_LIST.slice(7, 11).every((record) => record.checkedUtc === '2026-12-23')).toBe(true);
  });

  it('names only existing exhibits and keeps decimal DOI fractions out of note prose', () => {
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
    // Each label a note opens a part with, and the exhibit it names: number and element id.
    const exhibits = {
      'Exhibit 1 — FAME construction': ['01', 'builder'],
      'Exhibit 5 — collusion resistance': ['05', 'collusion'],
      'Exhibit 9 — FABESA': ['09', 'fabesa'],
      'Exhibit 10 — RW15': ['10', 'rw15'],
      'Exhibit 11 — update boundary': ['11', 'epoch-revocation'],
      'Exhibit 12 — key policy': ['12', 'kp-fame'],
      'Exhibit 13 — Fuzzy IBE and GPSW': ['13', 'origins'],
      'Exhibit 14 — ABAC and ETSI': ['14', 'standards'],
    } as const;
    for (const [number, id] of Object.values(exhibits)) {
      expect(source).toMatch(new RegExp(`id: '${id}',\\s+number: '${number}'`));
    }
    const used = READING_LIST.flatMap((record) => [...record.note.matchAll(/Exhibit \d+ — [^:]+(?=:)/g)].map((match) => match[0]));
    expect(new Set(used)).toEqual(new Set(Object.keys(exhibits)));
    for (const record of READING_LIST) {
      expect(record.note).toMatch(/^Exhibit \d+ — [^:]+: /);
      expect(record.note).not.toMatch(/\d+\.\d+/);
    }
    for (const [id, entries] of Object.entries(EXHIBIT_NOTES)) {
      expect(source.includes(`id: '${id}'`) || source.includes(`.id = '${id}'`)).toBe(true);
      for (const entry of entries) {
        expect(entry.why).not.toMatch(/\d+\.\d+/);
        // The Challenge card's sentence is the one that closes that source's Further reading note.
        const record = READING_LIST.find((item) => item.doi === entry.paper);
        expect(record?.note.endsWith(`Challenge: ${entry.why}`)).toBe(true);
      }
    }
  });

  it('renders visible DOI text exactly matching every DOI href, and labels the no-DOI standards', () => {
    expect(generatedSection).toContain('<section id="further-reading"');
    expect(generatedSection).toContain('Further reading');
    for (const record of READING_LIST) {
      if (record.doi) expect(generatedSection).toContain(`href="https://doi.org/${record.doi}" target="_blank" rel="noopener noreferrer">doi:${record.doi}</a>`);
      else expect(generatedSection).toContain(`href="${record.officialSource}" target="_blank" rel="noopener noreferrer">Official source (no DOI)</a>`);
    }
  });
});
