import 'crypto-lab-hidden-bit/experiments/style.css';
import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';

import { createAttributeChallenge } from './attribute-challenge';
import { withReading } from './reading';

export const PYTHON_STARTER = `def build_input() -> bytes:
    # byte 0 chooses global sk0/skPrime: 0 = Bob, 1 = Eve
    # byte 1 chooses the Doctor component: 0 = Bob, 1 = Eve
    # byte 2 chooses the Cardiology component: 0 = Bob, 1 = Eve
    return bytes([0, 0, 0])
`;

export const PYTHON_STRONGEST_SPLICE = `def build_input() -> bytes:
    # Bob supplies the global and Doctor pieces; Eve supplies Cardiology.
    return bytes([0, 0, 1])
`;

const exercise: StudentExercise<Uint8Array> = {
  id: 'fame-collusion-build',
  label: 'Build a collusion splice',
  description: 'Choose which of two independently randomized keys supplies each global and attribute component, then test whether the fresh record authenticates.',
  inputHint: 'Return exactly three bytes, each 0 or 1: global material, Doctor component, then Cardiology component. 0 selects Bob; 1 selects Eve.',
  apiHint: 'function build_input() returns Uint8Array([global, doctor, cardiology]); each value must be 0 or 1.',
  metric: {
    kind: 'build',
    explanation: 'Independent trials repeat fresh FAME setup, issuance, encryption and authenticated opening; success means the fresh target record passed its GCM tag.',
  },
  card: withReading('challenge', {
    construction: 'FAME over BLS12-381, followed by HKDF-SHA-256 and AES-256-GCM exactly as in the live lab',
    game: 'Make a Doctor-only key and a Cardiology-only key jointly open a fresh Doctor AND Cardiology record.',
    budget: 'No oracle calls. Return three selector bytes; each trial performs one complete fresh setup and check.',
    predict: 'The strongest splice and a random selector are both expected to authenticate zero records, apart from negligible accidental tag acceptance.',
  }),
  starter: 'function build_input() { return new Uint8Array([0, 0, 0]); }',
  python: {
    starter: PYTHON_STARTER,
    apiHint: 'def build_input() -> bytes returns exactly three selector bytes. Each byte is 0 for Bob or 1 for Eve, in global/Doctor/Cardiology order.',
  },
  worked: {
    source: 'function build_input() { return new Uint8Array([0, 0, 1]); }',
    pythonSource: PYTHON_STRONGEST_SPLICE,
    title: 'Try the strongest available splice',
    prediction: 'The policy rows are present, but no fresh record authenticates.',
    explanation: 'Bob supplies coherent global and Doctor pieces while Eve contributes the missing Cardiology component. That is the best syntactically valid splice, yet its per-user randomizers do not cancel. The same zero-success prediction applies when Eve supplies the global pieces.',
  },
  createGame: () => createAttributeChallenge(),
};

export function mountAttributeChallenge(panel: HTMLElement): void {
  panel.classList.add('student-workspace');
  panel.setAttribute('aria-label', 'Challenge');
  mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Build',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Choose a FAME key splice in Python and measure whether collusion ever authenticates a fresh record.',
    intro: 'Attribute-based encryption must resist users who combine keys that are individually insufficient. Your three bytes choose which holder supplies the global, Doctor, and Cardiology pieces of a candidate key. Each trial creates new keys and a new protected record, then checks the result through the same authenticated pipeline as the lab.',
    rules: 'Every trial performs fresh FAME setup, issues Bob only Doctor and Eve only Cardiology, encrypts a fresh record under Doctor AND Cardiology, and checks the selected splice with the real FAME/HKDF/AES-GCM path. Selecting a component a holder lacks is an invalid splice. A win requires the fresh record to authenticate; a return of the wrong type, length or byte value fails closed.',
    runtimeHint: 'Python runs in an isolated worker with an external deadline. The three bytes cross into the browser; all keys, FAME operations and record authentication stay in the authoritative JavaScript construction.',
    traceHint: 'The transcript records only selectors and whether decryption ran and authenticated. It never exports authority secrets, user randomizers, the FAME target element, AES key or fresh record.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'List which holder actually owns each attribute component.',
        'Try both choices of global material with Bob’s Doctor and Eve’s Cardiology pieces.',
        'Compare the measured zero-success result with a random three-bit control.',
        'Explain why policy satisfaction alone does not make mixed randomizers cancel.',
      ],
      handIn: 'Submit the three-byte program, prediction, completed run identifier, successes and Wilson interval, plus one paragraph distinguishing a measured attack attempt from a security proof.',
    },
    defaultTrials: 10,
    maxTrials: 10,
    pythonKit: { href: 'attribute-gate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'attribute-gate-collusion-experiment.json',
  });
}
