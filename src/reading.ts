import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Relevant sections were read from the catalog copies before these notes were
 * written. DOI metadata was verified with Crossref on 13 December 2026. */
export const READING_DATA = {
  papers: {
    fame: {
      doi: '10.1145/3133956.3134014',
      cite: 'Shashank Agrawal and Melissa Chase, “FAME,” Proceedings of the 2017 ACM SIGSAC Conference on Computer and Communications Security, 2017, pp. 665–682',
      short: 'Agrawal and Chase (2017)',
      library: 'EP2017-0807',
      checkedUtc: '2026-12-13',
    },
    fabesa: {
      doi: '10.1145/3658644.3670321',
      cite: 'Long Meng, Liqun Chen, Yangguang Tian and Mark Manulis, “FABESA: Fast (and Anonymous) Attribute-Based Encryption under Standard Assumption,” Proceedings of the 2024 ACM SIGSAC Conference on Computer and Communications Security, 2024, pp. 4688–4702',
      short: 'Meng et al. (2024)',
      library: 'CL328',
      checkedUtc: '2026-12-13',
    },
    rw15: {
      doi: '10.1007/978-3-662-47854-7_19',
      cite: 'Yannis Rouselakis and Brent Waters, “Efficient Statically-Secure Large-Universe Multi-Authority Attribute-Based Encryption,” Lecture Notes in Computer Science, 2015, pp. 315–332',
      short: 'Rouselakis and Waters (2015)',
      library: 'EP2015-0016',
      checkedUtc: '2026-12-13',
    },
    sue: {
      doi: '10.1016/j.tcs.2016.12.027',
      cite: 'Kwangsu Lee, Seung Geol Choi, Dong Hoon Lee, Jong Hwan Park and Moti Yung, “Self-updatable encryption: Time constrained access control with hidden attributes and better efficiency,” Theoretical Computer Science, 667, 2017, pp. 51–92',
      short: 'Lee et al. (2017)',
      library: 'EP2013-0762',
      checkedUtc: '2026-12-13',
    },
    bsw: {
      doi: '10.1109/SP.2007.11',
      cite: 'John Bethencourt, Amit Sahai and Brent Waters, “Ciphertext-Policy Attribute-Based Encryption,” 2007 IEEE Symposium on Security and Privacy, 2007, pp. 321–334',
      short: 'Bethencourt, Sahai and Waters (2007)',
      library: 'CL19554',
      checkedUtc: '2026-12-13',
    },
  },
  exhibits: {
    builder: [
      { paper: 'fame', why: 'The main construction figure gives the Type-3 Setup, KeyGen, Encrypt and Decrypt equations executed by the first eight exhibits.' },
      { paper: 'bsw', why: 'Sections 3–4 give the classic access-tree construction and per-user randomization that motivates the page’s explicit Type-3 boundary.' },
    ],
    collusion: [
      { paper: 'fame', why: 'The key-generation equations show the fresh per-user randomizers whose mixed components leave the residual displayed in this exhibit.' },
      { paper: 'bsw', why: 'The collusion-resistance discussion supplies the earlier access-tree comparison without transferring its symmetric-pairing implementation to BLS12-381.' },
    ],
    fabesa: [
      { paper: 'fabesa', why: 'The CP-A2BE construction figure and the anonymity and multi-use discussions delimit the browser wrapper’s claim.' },
    ],
    rw15: [
      { paper: 'rw15', why: 'The construction binds independently issued key components to one global identifier and states the static-security model used by this lesson.' },
    ],
    'epoch-revocation': [
      { paper: 'sue', why: 'The public ciphertext-update mechanism shows what the owner-assisted rewrap adaptation does not implement or prove.' },
    ],
    challenge: [
      { paper: 'fame', why: 'The construction figure identifies the global and per-attribute pieces the three selector bytes splice in the measured game.' },
      { paper: 'bsw', why: 'The original collusion-resistance motivation explains why combining individually insufficient keys is the relevant attack objective.' },
    ],
  },
  labels: {
    builder: 'Exhibit 1 — FAME construction',
    collusion: 'Exhibit 5 — collusion resistance',
    fabesa: 'Exhibit 9 — FABESA',
    rw15: 'Exhibit 10 — RW15',
    'epoch-revocation': 'Exhibit 11 — update boundary',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}
