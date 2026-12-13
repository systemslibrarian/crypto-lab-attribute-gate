import {
  createBudgetedGame,
  readBytes,
  type StudentGame,
} from 'crypto-lab-hidden-bit/experiments';

import { decrypt, encrypt, keygen, randomGT, setup, type SecretKey } from './fame/fame';
import { openRecord, sealRecord, toHex } from './fame/kem';
import { policyToMsp } from './fame/msp';
import { and, attr, formatPolicy } from './fame/policy';
import { secureRandom, type RandomSource } from './fame/rand';

export const SELECTOR_BYTES = 3;
export const DOCTOR = 0;
export const CARDIOLOGIST = 1;
const DOCTOR_LABEL = 'Doctor:1';
const CARDIOLOGY_LABEL = 'Cardiology:1';

/**
 * One fresh FAME collusion game. The three returned bits select the holder for
 * (1) sk0/skPrime, (2) the Doctor component and (3) the Cardiology component.
 * Bob has only Doctor and Eve has only Cardiology, so selecting a component a
 * holder does not own is an invalid splice, not invented key material.
 */
export async function createAttributeChallenge(
  rng: RandomSource = secureRandom,
): Promise<StudentGame<Uint8Array>> {
  const authority = setup(rng);
  const policy = and([attr('Doctor', 'challenge-doctor'), attr('Cardiology', 'challenge-cardiology')], 'challenge-and');
  const msp = policyToMsp(policy);
  const doctor = keygen(authority.msk, [DOCTOR_LABEL], rng, 'challenge-doctor').key;
  const cardiologist = keygen(authority.msk, [CARDIOLOGY_LABEL], rng, 'challenge-cardiology').key;
  const holders = [doctor, cardiologist] as const;
  const { element } = randomGT(rng, 'challenge-record-key');
  const { ciphertext } = encrypt(authority.pk, policy, msp, element, rng, 'challenge-ciphertext');
  const targetRecord = `fresh-record:${toHex(rng.bytes('challenge-record', 16))}`;
  const sealed = await sealRecord(element, targetRecord, formatPolicy(policy), rng, 'challenge-gcm');

  return createBudgetedGame({
    budget: 0,
    methods: {},
    parseResult(raw) {
      if (!(raw instanceof Uint8Array)) {
        throw new TypeError('build_input() must return bytes, not text, a number or a list.');
      }
      const selectors = readBytes(raw, 'build_input()', { exact: SELECTOR_BYTES });
      selectors.forEach((selector, index) => {
        if (selector !== DOCTOR && selector !== CARDIOLOGIST) {
          throw new TypeError(`build_input() byte ${index} must be 0 or 1.`);
        }
      });
      return selectors;
    },
    async judge(selectors) {
      const [globalHolder, doctorHolder, cardiologyHolder] = selectors;
      const doctorComponent = holders[doctorHolder]!.sk.get(DOCTOR_LABEL);
      const cardiologyComponent = holders[cardiologyHolder]!.sk.get(CARDIOLOGY_LABEL);
      if (!doctorComponent || !cardiologyComponent) {
        return {
          won: false,
          title: 'Selected component is absent',
          detail: 'Bob holds Doctor and Eve holds Cardiology. A selector cannot manufacture a component its chosen holder was never issued.',
          record: {
            selectors: Array.from(selectors),
            decryption_ran: false,
            authenticated: false,
          },
        };
      }

      const global = holders[globalHolder]!;
      const spliced: SecretKey = {
        labels: [DOCTOR_LABEL, CARDIOLOGY_LABEL],
        sk0: global.sk0,
        sk: new Map([
          [DOCTOR_LABEL, doctorComponent],
          [CARDIOLOGY_LABEL, cardiologyComponent],
        ]),
        skPrime: global.skPrime,
      };
      const result = decrypt(ciphertext, spliced);
      if (!result.ok) {
        return {
          won: false,
          title: 'Splice did not satisfy decryption',
          detail: result.detail,
          record: {
            selectors: Array.from(selectors),
            decryption_ran: true,
            authenticated: false,
          },
        };
      }
      const opened = await openRecord(result.recovered, sealed);
      const won = opened.ok && opened.plaintext === targetRecord;
      return {
        won,
        title: won ? 'Fresh target authenticated' : 'Collusion splice rejected',
        detail: won
          ? 'The selected pieces recovered the fresh FAME secret and the AES-GCM record authenticated.'
          : 'The policy rows were present, but the mixed per-user randomization recovered the wrong group element and AES-GCM rejected the fresh record.',
        record: {
          selectors: Array.from(selectors),
          decryption_ran: true,
          authenticated: won,
        },
      };
    },
  });
}
