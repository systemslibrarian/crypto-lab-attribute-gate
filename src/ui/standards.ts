/**
 * Exhibit 14 — Math or a server? ABAC (NIST SP 800-162, modeled) beside ABE
 * over one shared policy object, then where this lab sits in the ETSI ABE
 * standard (TS 103 532 V1.2.1) and its use cases (TS 103 458 V1.1.1).
 *
 * ETSI documents restrict reproduction: this file cites clause numbers and
 * paraphrases; it reproduces no ETSI text or formula.
 */
import { gtEquals } from '../fame/bls';
import { randomGT, setup, type Authority } from '../fame/fame';
import { and, attr, formatPolicy, or, threshold, type PolicyNode } from '../fame/policy';
import { secureRandom } from '../fame/rand';
import { decide, STORE_PROPERTIES } from '../abac/pdp';
import { expandLabels, kpDecrypt, kpEncrypt, kpKeygen } from '../kpfame/kpfame';
import { button, clear, el, liveRegion, section, select } from './dom';
import { chip, dataTable, failureText, Retirable } from './ext';

const rng = secureRandom;

const POLICIES: { value: string; label: string; build: () => PolicyNode }[] = [
  { value: 'pair', label: '(Doctor AND Cardiology) OR Emergency', build: () => or([and([attr('Doctor', 'a'), attr('Cardiology', 'b')], 'g'), attr('Emergency', 'c')], 'r') },
  { value: 'two-of-three', label: '2-of-(Doctor, Nurse, Night-shift)', build: () => threshold(2, [attr('Doctor', 'a'), attr('Nurse', 'b'), attr('Night-shift', 'c')], 'r') },
  { value: 'reuse', label: '(Doctor AND Cardiology) OR (Doctor AND Emergency)', build: () => or([and([attr('Doctor', 'a'), attr('Cardiology', 'b')], 'g1'), and([attr('Doctor', 'c'), attr('Emergency', 'd')], 'g2')], 'r') },
];

const SUBJECTS: string[][] = [
  ['Doctor', 'Cardiology'],
  ['Doctor'],
  ['Emergency'],
  ['Nurse', 'Night-shift'],
  ['Doctor', 'Emergency'],
  ['Cardiology', 'Nurse'],
];

/**
 * What this lab implements, by ETSI TS 103 532 clause. The table on the page
 * is generated from this, so it cannot claim more than the code does.
 */
export const ETSI_MAP: { clause: string; item: string; implemented: boolean; where: string }[] = [
  { clause: '4.2.2', item: 'CP-WATERS-KEM', implemented: false, where: 'Not built (an extension seam).' },
  { clause: '4.2.3.3', item: 'CP-FAME-KEM', implemented: true, where: 'Exhibits 1–8 (FAME Figure 3.1).' },
  { clause: '4.2.3.4', item: 'KP-FAME-KEM', implemented: true, where: 'Exhibit 12 (FAME Appendix B).' },
  { clause: '4.2.4', item: 'KP-GSPW-KEM', implemented: true, where: 'Exhibit 13, as GPSW §4.2 access trees; ETSI specifies the matrix (LSSS) form and derives each t_i from a hash of a secret and the attribute string, where this lab draws them independently.' },
  { clause: '4.4', item: 'Hybrid encryption (CPA)', implemented: false, where: 'ETSI uses a PRG and XOR; this lab uses HKDF-SHA-256 and AES-256-GCM instead. Neither is a CCA claim.' },
  { clause: '4.5', item: 'CCA-secure variants by re-encryption', implemented: false, where: 'Not built: the encryptor derandomises from a hash of a random seed, the key and the policy, and the decryptor re-encrypts and compares (the Fujisaki–Okamoto idea; ETSI does not use that name).' },
  { clause: '4.7', item: 'Revocation', implemented: false, where: 'Revocation lists, an expiry condition checked against the current time, or regenerating the universe. Exhibit 11’s epoch adaptation is this lab’s own, not ETSI’s mechanism.' },
  { clause: '5', item: 'Trust models: roles, models and functions', implemented: false, where: 'Roles such as data controller, data subject and platform provider; models for long-term storage and offline access; and functions from the authority to decryption. This page models the authority and the users as panels and builds none of the rest.' },
  { clause: '6.2', item: 'A platform provider with an X.509 PKI for distributing ABE keys and attributes', implemented: false, where: 'Not built.' },
  { clause: '6.3.3', item: 'Attribute assertions mapped to SAML', implemented: false, where: 'Not built.' },
];

/** ETSI TS 103 458 V1.1.1 (2018-06), use cases by clause, paraphrased. */
export const TS103458_USE_CASES: { clause: string; useCase: string }[] = [
  { clause: '4', useCase: 'Mobile services (requirements MO#1–MO#10)' },
  { clause: '5', useCase: 'Privacy-preserving federated WLANs (FW#1–FW#7)' },
  { clause: '6', useCase: 'Internet of Things (IoT#1–IoT#35), including export to untrusted storage, data bundled with its access policy, new policies for data already encrypted, offline access in constrained settings, and industrial IoT (6.3.1–6.3.7)' },
  { clause: '7', useCase: 'Cloud services' },
];

export class StandardsLesson {
  readonly element: HTMLElement;
  private authority: Authority | null = null;
  private policyChoice = 'pair';
  private readonly abacHost = liveRegion('ABAC and ABE comparison');
  private readonly abacRetire: Retirable;

  constructor() {
    this.abacHost.setAttribute('data-host', 'abac');
    this.abacRetire = new Retirable(this.abacHost, () => this.policyChoice, 'The policy', 'Decide and decrypt');
    const run = button('Decide and decrypt', () => void this.runAbac().catch((e) => this.fail(e)), 'btn btn-primary');
    run.id = 'abac-run';

    this.element = section(
      {
        id: 'standards',
        number: '14',
        title: 'Math or a server? ABAC, and the ABE standards',
        lede:
          'Most systems enforce attribute rules in software: a server holds the data and a policy decision function says yes or no. ABE enforces the same rule with algebra, so the stored data needs no guard. Same rule, two very different places for trust.',
      },
      el(
        'p',
        {},
        el('span', { class: 'code-tag', attrs: { 'data-modeled': 'true' } }, 'MODELED, NOT CRYPTOGRAPHY'),
        ' The ABAC column is a decision function in the sense of NIST SP 800-162, written as plain code that shares nothing with the matrix code, so it can cross-check the decryptions.',
      ),
      el(
        'div',
        { class: 'stack-row' },
        select('Shared policy', POLICIES.map((p) => ({ value: p.value, label: p.label })), (v) => {
          this.policyChoice = v;
          this.abacRetire.inputChanged();
        }, 'abac-policy', 'pair'),
        run,
      ),
      this.abacHost,
      dataTable(
        'Where each design puts its trust (stated as design properties, not measured outcomes)',
        ['', 'ABAC (server enforces)', 'ABE (algebra enforces)'],
        [
          ['What the store holds', STORE_PROPERTIES.abac.stored, STORE_PROPERTIES.abe.stored],
          ['What guards it', STORE_PROPERTIES.abac.guard, STORE_PROPERTIES.abe.guard],
          ['A policy change', STORE_PROPERTIES.abac.policyChange, STORE_PROPERTIES.abe.policyChange],
          ['Who can read', STORE_PROPERTIES.abac.whoCanRead, `${STORE_PROPERTIES.abe.whoCanRead} (Exhibits 6 and 12)`],
        ],
        { 'data-store-properties': 'true' },
      ),
      el('h3', { text: 'Where this lab sits in ETSI TS 103 532 V1.2.1 (2021-05)' }),
      el('p', {}, 'The standard specifies four CPA-secure attribute-based KEMs in clause 4.2. The table is generated from what this lab’s code implements. Clause numbers are cited; ETSI text is paraphrased, not reproduced.'),
      dataTable(
        'ETSI TS 103 532 clauses and this lab',
        ['Clause', 'Item', 'In this lab', 'Where, or why not'],
        ETSI_MAP.map((r) => [r.clause, r.item, el('span', { attrs: { 'data-etsi': r.item, 'data-implemented': String(r.implemented) } }, r.implemented ? 'implemented' : 'not implemented'), r.where]),
      ),
      el('h3', { text: 'ETSI TS 103 458 V1.1.1 (2018-06): the use cases' }),
      dataTable('High-level requirements by use case', ['Clause', 'Use case'], TS103458_USE_CASES.map((u) => [u.clause, u.useCase])),
      el('p', {}, 'NIST SP 800-162 (2014, updated 2019) defines ABAC: a subject’s, an object’s and the environment’s attributes are evaluated against policy by a decision point, and an enforcement point acts on the answer. That is the left-hand column above.'),
    );
  }

  async initialize(): Promise<void> {
    this.element.setAttribute('data-standards-ready', 'true');
  }

  private fail(e: unknown): void {
    clear(this.abacHost);
    this.abacHost.appendChild(el('p', { attrs: { role: 'alert' } }, chip('unexpected', 'fail', 'Unexpected error'), ` ${failureText(e)}`));
  }

  private async runAbac(): Promise<void> {
    this.authority ??= setup(rng);
    const auth = this.authority;
    const spec = POLICIES.find((p) => p.value === this.policyChoice)!;
    const policy = spec.build();
    const key = kpKeygen(auth.msk, policy, rng, `abac-${Date.now()}`).key;
    let agree = 0;
    const rows = SUBJECTS.map((subject, i) => {
      const abac = decide(policy, new Set(subject)).permit;
      const { element: m } = randomGT(rng, `abac-${i}`);
      const { ciphertext } = kpEncrypt(auth.pk, expandLabels(subject, 2), m, rng, `abac-${i}-${Date.now()}`);
      const out = kpDecrypt(ciphertext, key);
      const abe = out.ok && gtEquals(out.recovered, m);
      if (abac === abe) agree++;
      return [
        `{${subject.join(', ')}}`,
        el('span', { attrs: { 'data-abac': String(abac) } }, abac ? 'permit' : 'deny'),
        el('span', { attrs: { 'data-abe': String(abe) } }, abe ? 'decrypts' : 'refused'),
        abac === abe ? 'yes' : 'NO',
      ];
    });
    const all = agree === SUBJECTS.length;
    const measured = measureDifferences(auth);
    clear(this.abacHost);
    this.abacHost.append(
      el('div', { class: 'stack-row' }, chip('abac-agrees', all ? 'pass' : 'fail', all ? `ABAC and ABE agree on all ${SUBJECTS.length} attribute sets` : `They disagree on ${SUBJECTS.length - agree}`)),
      dataTable(`One policy, ${formatPolicy(policy)}, two enforcers`, ['Attributes', 'ABAC decision (modeled)', 'KP-FAME decryption (real)', 'Agree'], rows),
      measured,
    );
    this.abacRetire.shown();
  }
}

/**
 * The two differences the lesson describes, shown with this run's data
 * rather than asserted: where the plaintext sits, and what a policy change
 * does to a record that already exists. The scenario is fixed so it does not
 * depend on the policy picker.
 */
function measureDifferences(auth: Authority): HTMLElement {
  const before = or([and([attr('Doctor', 'a'), attr('Cardiology', 'b')], 'g'), attr('Emergency', 'c')], 'r');
  const after = and([attr('Doctor', 'a'), attr('Cardiology', 'b')], 'r');
  const subject = new Set(['Emergency']);
  const stamp = Date.now();
  const { element: m } = randomGT(rng, 'store');
  // ABAC: the store holds the record itself.
  const abacStore: { readonly body: typeof m } = { body: m };
  // ABE: the store holds a KP-FAME ciphertext labelled {Emergency}.
  const { ciphertext } = kpEncrypt(auth.pk, expandLabels(['Emergency'], 2), m, rng, `store-${stamp}`);
  const abacHoldsMessage = gtEquals(abacStore.body, m);
  const abeHoldsMessage = gtEquals(ciphertext.ctPrime, m);
  const oldKey = kpKeygen(auth.msk, before, rng, `before-${stamp}`).key;
  const abacBefore = decide(before, subject).permit;
  const abacAfter = decide(after, subject).permit;
  const oldOut = kpDecrypt(ciphertext, oldKey);
  const oldKeyStillOpens = oldOut.ok && gtEquals(oldOut.recovered, m);
  const newKey = kpKeygen(auth.msk, after, rng, `after-${stamp}`).key;
  const newOut = kpDecrypt(ciphertext, newKey);
  const newKeyOpens = newOut.ok && gtEquals(newOut.recovered, m);
  const authorityKey = kpKeygen(auth.msk, attr('Emergency', 'x'), rng, `authority-${stamp}`).key;
  const authorityOut = kpDecrypt(ciphertext, authorityKey);
  const authorityReads = authorityOut.ok && gtEquals(authorityOut.recovered, m);
  const yes = (b: boolean) => (b ? 'yes' : 'no');
  return dataTable(
    'The differences, measured in this run: one record labelled {Emergency}; the rule (Doctor AND Cardiology) OR Emergency is then narrowed to Doctor AND Cardiology',
    ['Question', 'ABAC (modeled)', 'ABE (KP-FAME, real)'],
    [
      ['Is the stored object the message itself?', el('span', { attrs: { 'data-field': 'abac-stores-message' } }, yes(abacHoldsMessage)), el('span', { attrs: { 'data-field': 'abe-stores-message' } }, yes(abeHoldsMessage))],
      ['Before the change, may {Emergency} read it?', el('span', { attrs: { 'data-field': 'abac-before' } }, abacBefore ? 'permit' : 'deny'), el('span', { attrs: { 'data-field': 'abe-before' } }, oldKeyStillOpens ? 'the key issued under the old rule decrypts' : 'refused')],
      ['After the change?', el('span', { attrs: { 'data-field': 'abac-after' } }, `${abacAfter ? 'permit' : 'deny'}, from the next request on`), el('span', { attrs: { 'data-field': 'abe-old-key-after' } }, oldKeyStillOpens ? 'the old key still decrypts: an issued key cannot be called back' : 'the old key no longer decrypts')],
      ['Does a key issued under the new rule open it?', '—', el('span', { attrs: { 'data-field': 'abe-new-key' } }, yes(newKeyOpens))],
      ['Can whoever runs the system read it anyway?', 'yes: the store and the monitor hold plaintext', el('span', { attrs: { 'data-field': 'authority-reads' } }, authorityReads ? 'yes: the authority minted a key for Emergency and it decrypted' : 'no')],
    ],
    { 'data-measured': 'true' },
  );
}

export function createStandardsLesson(): StandardsLesson {
  return new StandardsLesson();
}
