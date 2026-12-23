import 'crypto-lab-hidden-bit/experiments/style.css';
import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';

import { createAttributeChallenge } from './attribute-challenge';
import { withReading } from './reading';

export const PYTHON_STARTER = `def build_input() -> bytes:
    # Return 3 bytes. Each byte is 0 for Bob or 1 for Eve.
    # byte 0: who gives the shared key parts sk0 and sk'
    # byte 1: who gives the Doctor component
    # byte 2: who gives the Cardiology component
    # Bob was issued only Doctor. Eve was issued only Cardiology.
    # TODO: choose the 3 bytes of the strongest spliced key.
    return bytes([0, 0, 0])
`;

export const PYTHON_STRONGEST_SPLICE = `def build_input() -> bytes:
    # Only Bob has a Doctor component, so byte 1 is 0 (Bob).
    # Only Eve has a Cardiology component, so byte 2 is 1 (Eve).
    # Byte 0 may be either holder. Here Bob gives sk0 and sk'.
    # The key now has both components that the policy asks for, so decryption runs.
    # It still fails: Eve's component is blinded with Eve's own random values,
    # and they do not cancel against Bob's sk0 and sk'.
    return bytes([0, 0, 1])
`;

/** The shared quick reference says that build_input() returns serialized bytes. Here it returns 3 selector bytes. */
export const QUICK_REFERENCE_ANSWER = 'In this Challenge, <code>build_input()</code> takes no oracle and returns exactly 3 bytes, each 0 (Bob) or 1 (Eve): <code>return bytes([0, 0, 0])</code>. A list, a text or a number is refused.';

const exercise: StudentExercise<Uint8Array> = {
  id: 'fame-collusion-build',
  label: 'Build a collusion splice',
  description: 'Choose who gives each part of one spliced key: Bob, who has only Doctor, or Eve, who has only Cardiology. Then see whether the key opens a fresh record that needs both Doctor and Cardiology.',
  inputHint: "Return exactly 3 bytes, each 0 (Bob) or 1 (Eve). Byte 0 chooses who gives the shared parts sk0 and sk', byte 1 who gives the Doctor component, and byte 2 who gives the Cardiology component.",
  apiHint: "build_input() returns 3 bytes [shared parts, Doctor, Cardiology]; each byte is 0 (Bob) or 1 (Eve).",
  metric: {
    kind: 'build',
    explanation: 'Each game makes a new FAME authority, new keys for Bob and Eve and a new record. A win means that your spliced key opened the record: decryption gave the right value, and the AES-GCM check accepted the record.',
  },
  card: withReading('challenge', {
    construction: 'FAME over BLS12-381 (the code that runs the exhibits above), with HKDF-SHA-256 and AES-256-GCM sealing the record',
    game: 'Bob has a key for Doctor only, and Eve has a key for Cardiology only. A fresh record is sealed under Doctor AND Cardiology. Your 3 bytes build one key from their parts.',
    budget: 'No oracle calls. Your program only returns the 3 bytes. Each game runs one fresh setup and, if your key is complete, one decryption and one record check.',
    predict: 'Which of the 8 possible answers build a key with both components? Out of 10 fresh games, how many records do you expect the best of them to open?',
  }),
  starter: 'function build_input() { return new Uint8Array([0, 0, 0]); }',
  python: {
    starter: PYTHON_STARTER,
    apiHint: "def build_input() -> bytes: return exactly 3 bytes, each 0 (Bob) or 1 (Eve), in this order: shared parts sk0 and sk', Doctor component, Cardiology component.",
  },
  worked: {
    source: 'function build_input() { return new Uint8Array([0, 0, 1]); }',
    pythonSource: PYTHON_STRONGEST_SPLICE,
    title: 'The strongest splice',
    prediction: 'The key has both components that the policy asks for, so decryption runs. Still, no record opens: expect 0 wins out of 10.',
    explanation: "Only the answers 0, 0, 1 and 1, 0, 1 build a complete key, because Bob must give Doctor and Eve must give Cardiology. Both run FAME decryption, and both fail. KeyGen blinds every component of a key with that key's own fresh random values r1 and r2, and the blinding cancels only against the sk0 and sk' of the same key. The borrowed component leaves a leftover factor, so decryption returns a wrong value and AES-GCM rejects the record. A key whose parts all come from one holder would open it. The exhibit “Where ABE came from” (13) shows a broken design without per-user random values, where pooling keys does open the record.",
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
    goal: "Pool Bob's and Eve's keys in Python, and measure whether the spliced key ever opens a fresh record.",
    intro: 'Bob has a key for Doctor only, and Eve has a key for Cardiology only. A record sealed under Doctor AND Cardiology needs both. Your program chooses who gives each part of one spliced key, as in the Collusion exhibit (05). Every game makes new keys and a new record, and checks your key with the same FAME decryption as the exhibits.',
    rules: "Every game runs a fresh FAME setup, gives Bob only Doctor and Eve only Cardiology, and seals a fresh record under Doctor AND Cardiology. Your 3 bytes choose who gives sk0 and sk', the Doctor component and the Cardiology component. You win a game only if the spliced key opens the record: decryption must return the right value, so that the AES-GCM check accepts the record. If you ask a holder for a component that this holder does not have, no key is built and the game is lost. A wrong type, a wrong length or a byte other than 0 or 1 stops the run with an error, never a win.",
    runtimeHint: 'Your Python runs in an isolated worker with a time limit. Only your 3 bytes reach the game. The keys, the decryption and the record check stay in the page and are never shown to your program.',
    traceHint: "This box shows the result of the last game only. The game never shows the authority's secrets, the users' random values, the decrypted value, the AES key or the record.",
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'List which holder has which component: Bob has Doctor, Eve has Cardiology.',
        'Before you run anything, write down which of the 8 possible answers build a key with both components, and how many of 10 records you expect them to open.',
        'Run each answer from your list as its own batch, and compare the results with your prediction.',
        'Press Step one a few times with a program that returns random bytes. Which answers fail before decryption, and which fail after it?',
        'Use the Collusion exhibit (05) to explain why a key that satisfies the policy still decrypts to a wrong value.',
      ],
      handIn: 'Your program, your prediction, the file from Export experiment JSON, and one paragraph that answers this question: why do 0 wins in 10 games not prove that FAME resists collusion?',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'attribute-gate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'attribute-gate-collusion-experiment.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        if ((item.textContent ?? '').includes('serialized bytes')) item.innerHTML = QUICK_REFERENCE_ANSWER;
      }
    },
  });
}
