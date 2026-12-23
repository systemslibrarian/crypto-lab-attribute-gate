import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). Relevant sections
 * were read before the notes were written, and each `checkedUtc` is the day that the source's
 * identifier was verified (docs/doi-verification.json). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Challenge card also points at two sources from inside its own panel: the Further reading
 * entries with these DOIs, under the short names that the card's links show. */
const FAME = '10.1145/3133956.3134014';
const BSW = '10.1109/SP.2007.11';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [FAME]: 'Agrawal and Chase (2017)',
  [BSW]: 'Bethencourt, Sahai and Waters (2007)',
};

/** The card's own sentence for each source. The same sentences close those entries' notes in
 * src/reading.json. */
export const EXHIBIT_NOTES = {
  challenge: [
    { paper: FAME, why: 'The construction figure gives the parts of a KeyGen key: sk0, one component per attribute, and sk\'. Your 3 bytes take these parts from Bob or Eve.' },
    { paper: BSW, why: 'The abstract states that the scheme is secure against collusion attacks. This game tries such an attack on FAME: two users pool keys that each fail the policy alone.' },
  ],
} as const;

function paperFromList(doi: string): ReadingPaper {
  const record = READING_LIST.find((entry) => entry.doi === doi);
  if (!record) throw new Error(`The Challenge card cites ${doi}, which is not in src/reading.json.`);
  return {
    doi,
    cite: record.citation.replace(/\.$/, ''),
    short: SHORT_NAMES[doi]!,
    library: record.catalogId ?? doi,
    checkedUtc: record.checkedUtc,
  };
}

const CARD_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((doi) => [doi, paperFromList(doi)])),
  exhibits: EXHIBIT_NOTES,
  labels: {},
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(CARD_READING, id, card);
}
