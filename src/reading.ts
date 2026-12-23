import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Relevant sections were read from the catalog copies before these notes were
 * written. DOI metadata was verified with Crossref on 13 December 2026 for the
 * first five entries and on 17 December 2026 for the extension's entries; the
 * two ETSI standards have no DOI and link to ETSI's own delivery directory. */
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
    sw05: {
      doi: '10.1007/11426639_27',
      cite: 'Amit Sahai and Brent Waters, “Fuzzy Identity-Based Encryption,” Advances in Cryptology – EUROCRYPT 2005, Lecture Notes in Computer Science, 2005, pp. 457–473 (the catalog copy is the earlier IACR ePrint version, report 2004/086)',
      short: 'Sahai and Waters (2005)',
      library: 'CL433',
      checkedUtc: '2026-12-17',
    },
    gpsw: {
      doi: '10.1145/1180405.1180418',
      cite: 'Vipul Goyal, Omkant Pandey, Amit Sahai and Brent Waters, “Attribute-Based Encryption for Fine-Grained Access Control of Encrypted Data,” Proceedings of the 13th ACM Conference on Computer and Communications Security, 2006, pp. 89–98',
      short: 'Goyal, Pandey, Sahai and Waters (2006)',
      library: 'CL305',
      checkedUtc: '2026-12-17',
    },
    etsi532: {
      url: 'https://www.etsi.org/deliver/etsi_ts/103500_103599/103532/01.02.01_60/ts_103532v010201p.pdf',
      cite: 'ETSI, “CYBER; Attribute Based Encryption for Attribute Based Access Control,” Technical Specification ETSI TS 103 532 V1.2.1, May 2021',
      short: 'ETSI TS 103 532 (2021)',
      library: 'ETSI-TS-103532',
      checkedUtc: '2026-12-17',
    },
    etsi458: {
      url: 'https://www.etsi.org/deliver/etsi_ts/103400_103499/103458/01.01.01_60/ts_103458v010101p.pdf',
      cite: 'ETSI, “CYBER; Application of Attribute Based Encryption (ABE) for PII and personal data protection on IoT devices, WLAN, cloud and mobile services – High level requirements,” Technical Specification ETSI TS 103 458 V1.1.1, June 2018',
      short: 'ETSI TS 103 458 (2018)',
      library: 'ETSI-TS-103458',
      checkedUtc: '2026-12-17',
    },
    nist162: {
      doi: '10.6028/NIST.SP.800-162',
      cite: 'Vincent C. Hu, David Ferraiolo, Rick Kuhn, Adam Schnitzer, Kenneth Sandlin, Robert Miller and Karen Scarfone, “Guide to Attribute Based Access Control (ABAC) Definition and Considerations,” NIST Special Publication 800-162, National Institute of Standards and Technology, January 2014 (includes updates as of August 2019)',
      short: 'Hu et al. (2014)',
      library: 'NIST-SP-800-162',
      checkedUtc: '2026-12-17',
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
    'kp-fame': [
      { paper: 'fame', why: 'Appendix B gives the key-policy KeyGen, Encrypt and Decrypt this lesson runs from the same Setup as the ciphertext-policy scheme; check where each group element lands and how the one-use restriction moves to the ciphertext.' },
      { paper: 'gpsw', why: 'The introduction’s two-analyst example and the audit-log application near the end are the scenario retold here; the key-policy idea itself is the paper’s contribution.' },
    ],
    origins: [
      { paper: 'sw05', why: 'Section 3 sets aside issuing one key per attribute because colluders can pool keys; Section 4 then gives each user a fresh random polynomial behind a single threshold gate. The strawman is the Section 3 design.' },
      { paper: 'gpsw', why: 'The Section 4 construction chooses one polynomial per tree node from the root down and decrypts from the leaves up by Lagrange interpolation; compare it with the tree exhibit’s gate table.' },
      { paper: 'fame', why: 'Appendix F benchmarks GPSW in asymmetric groups, which is the placement this exhibit uses; the paper’s own proofs remain in symmetric groups.' },
    ],
    standards: [
      { paper: 'etsi532', why: 'Clause 4 specifies the four attribute-based KEMs and the hybrid and CCA wrappers; clauses 5 and 6 cover trust models and key distribution. The clause map on the page says which parts this lab implements.' },
      { paper: 'etsi458', why: 'Clauses 4 to 7 list high-level requirements for mobile, federated wireless, IoT and cloud use; the IoT clause is where data bundled with its own access policy is motivated.' },
      { paper: 'nist162', why: 'Defines the decision point and enforcement point that the modeled ABAC column stands in for; ABE replaces neither the definition nor its policy language.' },
    ],
    challenge: [
      { paper: 'fame', why: 'The construction figure gives the parts of a KeyGen key: sk0, one component per attribute, and sk\'. Your 3 bytes take these parts from Bob or Eve.' },
      { paper: 'bsw', why: 'The abstract states that the scheme is secure against collusion attacks. This game tries such an attack on FAME: two users pool keys that each fail the policy alone.' },
    ],
  },
  labels: {
    builder: 'Exhibit 1 — FAME construction',
    collusion: 'Exhibit 5 — collusion resistance',
    fabesa: 'Exhibit 9 — FABESA',
    rw15: 'Exhibit 10 — RW15',
    'epoch-revocation': 'Exhibit 11 — update boundary',
    'kp-fame': 'Exhibit 12 — key policy',
    origins: 'Exhibit 13 — Fuzzy IBE and GPSW',
    standards: 'Exhibit 14 — ABAC and ETSI',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}
