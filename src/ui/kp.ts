/**
 * Exhibit 12 — Put the policy in the key (KP-FAME, FAME Appendix B).
 *
 * One authority from the same `setup()` as the CP exhibits issues CP and KP
 * keys side by side. Every open/closed cell, every count and every leftover
 * below is computed from real BLS12-381 objects in this tab.
 */
import { gtDiv, gtEquals, gtToHex } from '../fame/bls';
import { decrypt as cpDecrypt, encrypt as cpEncrypt, keygen as cpKeygen, randomGT, setup, type Authority } from '../fame/fame';
import { openRecord, sealRecord } from '../fame/kem';
import { policyToMsp } from '../fame/msp';
import { AttributeRegistry } from '../fame/oneuse';
import { and, attr, formatPolicy, or, threshold, type PolicyNode } from '../fame/policy';
import { secureRandom } from '../fame/rand';
import { expandLabels, kpDecrypt, kpEncrypt, kpKeygen, kpPredictedResidual, spliceKey, type KpKey } from '../kpfame/kpfame';
import { button, clear, disclosure, el, liveRegion, section, select } from './dom';
import { chip, dataTable, failureText, Retirable, short } from './ext';

const rng = secureRandom;

/** GPSW §7's audit-log scenario, in this lab's own words and data. */
const ANALYSTS: { name: string; policy: () => PolicyNode }[] = [
  { name: 'Ana (breach review)', policy: () => and([attr('Kind-Login', 'k1'), attr('Week-49', 'k2')], 'k0') },
  { name: 'Ben (one user, any kind)', policy: () => attr('User-Okafor', 'b1') },
  { name: 'Cy (2 of: Week-49, Kind-Export, User-Lindqvist)', policy: () => threshold(2, [attr('Week-49', 'c1'), attr('Kind-Export', 'c2'), attr('User-Lindqvist', 'c3')], 'c0') },
];
const ENTRIES: { id: string; attrs: string[] }[] = [
  { id: 'entry 1', attrs: ['User-Okafor', 'Week-49', 'Kind-Login'] },
  { id: 'entry 2', attrs: ['User-Lindqvist', 'Week-49', 'Kind-Export'] },
  { id: 'entry 3', attrs: ['User-Okafor', 'Week-50', 'Kind-Export'] },
  { id: 'entry 4', attrs: ['User-Lindqvist', 'Week-50', 'Kind-Login'] },
];

export class KpLesson {
  readonly element: HTMLElement;
  private authority: Authority | null = null;
  private readonly gridHost = liveRegion('Audit-log grid result');
  private readonly spliceHost = liveRegion('KP splice result');
  private readonly oneUseHost = liveRegion('One-use cost result');
  private readonly authorityHost = liveRegion('Authority mint result');
  private recordChoice = 'xz';
  private readonly spliceRetire: Retirable;

  constructor() {
    this.gridHost.setAttribute('data-host', 'kp-grid');
    this.spliceHost.setAttribute('data-host', 'kp-splice');
    this.oneUseHost.setAttribute('data-host', 'kp-oneuse');
    this.authorityHost.setAttribute('data-host', 'kp-authority');
    this.spliceRetire = new Retirable(this.spliceHost, () => this.recordChoice, 'The record', 'Splice and try');

    const gridButton = button('Encrypt the log and let each analyst try', () => void this.runGrid().catch((e) => this.fail(this.gridHost, e)), 'btn btn-primary');
    gridButton.id = 'kp-grid-run';
    const spliceButton = button('Splice and try', () => void this.runSplice().catch((e) => this.fail(this.spliceHost, e)), 'btn btn-primary');
    spliceButton.id = 'kp-splice-run';
    const oneUseButton = button('Measure k = 1, 2, 3', () => void this.runOneUse().catch((e) => this.fail(this.oneUseHost, e)), 'btn');
    oneUseButton.id = 'kp-oneuse-run';
    const authorityButton = button('Let the authority mint a key and read', () => void this.runAuthority().catch((e) => this.fail(this.authorityHost, e)), 'btn');
    authorityButton.id = 'kp-authority-run';

    this.element = section(
      {
        id: 'kp-fame',
        number: '12',
        title: 'Put the policy in the key (KP-FAME)',
        lede:
          'So far the rule travelled with the record and keys held attributes. Flip it: label each record with plain attributes and write the rule into the key. That fits logs and sensor data, where the writer knows what a record is about but not who will be allowed to read it. FAME’s own key-policy scheme uses the same setup, so one authority can do both.',
      },
      el('p', {}, 'An audit log: each entry is labelled with who, when and what kind of event. Each analyst’s key carries a policy. Every cell below is a real decryption.'),
      el('div', { class: 'stack-row' }, gridButton),
      this.gridHost,
      el('h3', { text: 'Two analysts try to combine their keys' }),
      el(
        'p',
        {},
        'Alice’s key says X AND Y; Bob’s says Y AND Z. A spliced key takes Alice’s X row and Bob’s Z row and claims X AND Z, which the record satisfies. Decryption runs, and the per-key randomness decides the outcome.',
      ),
      el(
        'div',
        { class: 'stack-row' },
        select(
          'Record labelled',
          [
            { value: 'xz', label: '{X, Z}' },
            { value: 'y', label: '{Y} (GPSW’s own example)' },
          ],
          (v) => {
            this.recordChoice = v;
            this.spliceRetire.inputChanged();
          },
          'kp-record',
          'xz',
        ),
        spliceButton,
      ),
      this.spliceHost,
      el('h3', { text: 'The one-use restriction moves to the ciphertext' }),
      el(
        'p',
        {},
        'FAME needs each attribute to label at most one matrix row. With the rule in the key, a key policy that names Doctor k times has rows Doctor:1…Doctor:k, and every record labelled Doctor must carry all k copies, since the writer cannot know which copy a future key uses. This is this lab’s derivation from FAME §3, not a sentence in the paper; the counts below are measured.',
      ),
      el('div', { class: 'stack-row' }, oneUseButton),
      this.oneUseHost,
      el('div', { class: 'stack-row' }, authorityButton),
      this.authorityHost,
      disclosure(
        'What this lesson does not claim',
        el('ul', {},
          el('li', {}, 'FAME Appendix B says correctness and security can be proved in a manner very similar to FAME’s; the paper does not give that proof, and this page does not say “proved fully secure” for the key-policy scheme.'),
          el('li', {}, 'No CCA claim: the AES-GCM wrapper is the lab’s adaptation, as on the ciphertext-policy side.'),
          el('li', {}, 'Moving the policy into the key does not revoke anything: a key keeps working on every record its policy accepts.'),
          el('li', {}, 'The authority can still read everything: it can mint a key for any policy (the button above does).'),
        ),
      ),
    );
  }

  async initialize(): Promise<void> {
    this.element.setAttribute('data-kp-ready', 'true');
  }

  private auth(): Authority {
    this.authority ??= setup(rng);
    return this.authority;
  }

  private fail(host: HTMLElement, e: unknown): void {
    clear(host);
    host.appendChild(el('p', { attrs: { role: 'alert' } }, chip('unexpected', 'fail', 'Unexpected error'), ` ${failureText(e)}`));
  }

  private async runGrid(): Promise<void> {
    const auth = this.auth();
    const keys = ANALYSTS.map((a, i) => ({ ...a, key: kpKeygen(auth.msk, a.policy(), rng, `grid-${i}-${Date.now()}`).key }));
    const rows: (string | Node)[][] = [];
    let cells = 0;
    let opened = 0;
    for (const entry of ENTRIES) {
      const { element: m } = randomGT(rng, `grid-${entry.id}`);
      const { ciphertext } = kpEncrypt(auth.pk, expandLabels(entry.attrs, 1), m, rng, `grid-${entry.id}`);
      const sealed = await sealRecord(m, `${entry.id}: ${entry.attrs.join(', ')}`, 'attribute-gate/kp-grid', rng);
      const row: (string | Node)[] = [`${entry.id} {${entry.attrs.join(', ')}}`];
      for (const a of keys) {
        const out = kpDecrypt(ciphertext, a.key);
        cells++;
        let ok = false;
        if (out.ok) ok = (await openRecord(out.recovered, sealed)).ok;
        if (ok) opened++;
        const cell = chip(`grid-${entry.id}-${a.name.split(' ')[0]}`, ok ? 'pass' : 'neutral', ok ? 'opens' : 'refused');
        cell.setAttribute('data-opened', String(ok));
        row.push(cell);
      }
      rows.push(row);
    }
    // Where the policy lives: the same authority issues a CP key and a KP key.
    const policy = and([attr('Kind-Login', 'w1'), attr('Week-49', 'w2')], 'w0');
    const cpKey = cpKeygen(auth.msk, expandLabels(['Kind-Login', 'Week-49'], 1), rng, `where-${Date.now()}`).key;
    const { element: m } = randomGT(rng, 'where');
    const cpCt = cpEncrypt(auth.pk, policy, policyToMsp(policy), m, rng, `where-${Date.now()}`).ciphertext;
    const kp = kpKeygen(auth.msk, policy, rng, `where-kp-${Date.now()}`).key;
    const kpCt = kpEncrypt(auth.pk, expandLabels(['Kind-Login', 'Week-49'], 1), m, rng, `where-kp-${Date.now()}`).ciphertext;
    const cpOk = (() => {
      const o = cpDecrypt(cpCt, cpKey);
      return o.ok && gtEquals(o.recovered, m);
    })();
    const kpOk = (() => {
      const o = kpDecrypt(kpCt, kp);
      return o.ok && gtEquals(o.recovered, m);
    })();
    clear(this.gridHost);
    this.gridHost.append(
      el('div', { class: 'stack-row' }, chip('kp-grid', 'pass', `${opened} of ${cells} cells opened, each by a real decryption and an AES-GCM tag`)),
      dataTable('Analysts (columns) against log entries (rows)', ['Entry', ...ANALYSTS.map((a) => a.name)], rows, { 'data-kp-grid': 'true' }),
      dataTable(
        'Where the policy lives, from one authority in this run',
        ['', 'CP-FAME (Exhibits 1–8)', 'KP-FAME (this exhibit)'],
        [
          ['The key carries', 'attribute labels: Kind-Login:1, Week-49:1', `the policy ${formatPolicy(policy)}`],
          ['The ciphertext carries', `the policy, as ${cpCt.ct.length} matrix rows`, `the labels, as ${kpCt.ct.size} triples`],
          ['Key size (G1 triples)', String(cpKey.sk.size + 1), el('span', { attrs: { 'data-field': 'kp-key-rows' } }, String(kp.rows.size))],
          ['Decrypts its own ciphertext', el('span', { attrs: { 'data-field': 'cp-own' } }, cpOk ? 'yes' : 'no'), el('span', { attrs: { 'data-field': 'kp-own' } }, kpOk ? 'yes' : 'no')],
        ],
      ),
      el('p', { attrs: { 'data-field': 'same-authority' } }, `Both keys came from one setup() in this tab (authority public key fingerprint ${short(gtToHex(auth.pk.T1), 10)}).`),
    );
  }

  private async runSplice(): Promise<void> {
    const auth = this.auth();
    const stamp = Date.now();
    const alice = kpKeygen(auth.msk, and([attr('X', 'a1'), attr('Y', 'a2')], 'a0'), rng, `alice-${stamp}`);
    const bob = kpKeygen(auth.msk, and([attr('Y', 'b1'), attr('Z', 'b2')], 'b0'), rng, `bob-${stamp}`);
    const labels = this.recordChoice === 'xz' ? ['X', 'Z'] : ['Y'];
    const { element: m } = randomGT(rng, `splice-${stamp}`);
    const { ciphertext, witness } = kpEncrypt(auth.pk, expandLabels(labels, 1), m, rng, `splice-${stamp}`);
    const sealed = await sealRecord(m, 'incident 2026-1187: credential stuffing from three subnets', 'attribute-gate/kp-splice', rng);
    const a = kpDecrypt(ciphertext, alice.key);
    const b = kpDecrypt(ciphertext, bob.key);
    const parts: Node[] = [
      dataTable(
        `Each key alone, on a record labelled {${labels.join(', ')}}`,
        ['Key', 'Outcome', 'Named cause'],
        [
          ['Alice: X AND Y', chip('kp-alice', a.ok ? 'fail' : 'neutral', a.ok ? 'opened' : 'refused'), a.ok ? '' : a.detail],
          ['Bob: Y AND Z', chip('kp-bob', b.ok ? 'fail' : 'neutral', b.ok ? 'opened' : 'refused'), b.ok ? '' : b.detail],
        ],
      ),
    ];
    if (this.recordChoice === 'xz') {
      const spliced = spliceKey(and([attr('X', 's1'), attr('Z', 's2')], 's0'), { holder: 'Alice', key: alice.key }, [{ holder: 'Bob', key: bob.key }]);
      const out = kpDecrypt(ciphertext, spliced.key);
      if (out.ok) {
        const tag = await openRecord(out.recovered, sealed);
        const residual = gtDiv(out.recovered, m);
        const predicted = kpPredictedResidual(spliced.key, out.reconstruction, alice.witness.Br, (i) => (spliced.donorOfRow.get(i) === 'Alice' ? alice.witness.Br : bob.witness.Br), witness);
        const agree = gtEquals(residual, predicted);
        parts.push(
          el(
            'div',
            { class: 'stack-row' },
            chip('kp-splice-policy', 'pass', 'Spliced key satisfies X AND Z'),
            chip('kp-splice', tag.ok ? 'fail' : 'pass', tag.ok ? 'Collusion succeeded' : 'COLLUSION_BLOCKED: decryption ran, the GCM tag rejected'),
            chip('kp-residual-matches', agree ? 'pass' : 'fail', agree ? 'Leftover recomputed from r and s: equal' : 'Leftover routes disagree'),
          ),
          dataTable('The leftover factor, two routes', ['Route', 'GT element (prefix)'], [
            ['recovered ÷ message (decryption)', el('code', { attrs: { 'data-field': 'residual' } }, short(gtToHex(residual)))],
            ['predicted from Br and s (no decryption)', el('code', { attrs: { 'data-field': 'predicted' } }, short(gtToHex(predicted)))],
          ]),
          el('p', {}, `Rows came from: ${[...spliced.donorOfRow.values()].join(' and ')}. Alice’s sk0 carries her r; Bob’s Z row carries his. The terms that would cancel for one person are left over.`),
        );
      }
    } else {
      parts.push(el('p', {}, 'GPSW’s example from their introduction: neither key is satisfied by {Y} alone, and nothing two policies share can be pooled into a satisfied one.'));
    }
    clear(this.spliceHost);
    this.spliceHost.append(...parts);
    this.spliceRetire.shown();
  }

  private async runOneUse(): Promise<void> {
    const auth = this.auth();
    const stamp = Date.now();
    const rows: (string | Node)[][] = [];
    for (const k of [1, 2, 3]) {
      const policy = or(Array.from({ length: k }, (_, i) => and([attr('Doctor', `d${i}`), attr(`Ward${i + 1}`, `w${i}`)], `g${i}`)), `r${k}`);
      const { element: m } = randomGT(rng, `oneuse-${k}`);
      const { ciphertext } = kpEncrypt(auth.pk, expandLabels(['Doctor', `Ward${k}`], k), m, rng, `oneuse-${k}-${stamp}`);
      const key = kpKeygen(auth.msk, policy, rng, `oneuse-${k}-${stamp}`).key;
      const out = kpDecrypt(ciphertext, key);
      const registry = new AttributeRegistry();
      registry.observePolicy(policy);
      const cp = cpKeygen(auth.msk, registry.expand(['Doctor']), rng, `oneuse-cp-${k}-${stamp}`).key;
      const doctorTriples = [...ciphertext.ct.keys()].filter((l) => l.startsWith('Doctor:')).length;
      rows.push([
        String(k),
        el('span', { attrs: { 'data-field': `kp-ct-doctor-${k}` } }, String(doctorTriples)),
        el('span', { attrs: { 'data-field': `cp-key-doctor-${k}` } }, String([...cp.sk.keys()].filter((l) => l.startsWith('Doctor:')).length)),
        out.ok && gtEquals(out.recovered, m) ? 'yes' : 'no',
      ]);
    }
    clear(this.oneUseHost);
    this.oneUseHost.append(
      dataTable('Doctor used k times by the policy: who pays, measured', ['k', 'KP: Doctor triples in the ciphertext', 'CP: Doctor components in a key', 'KP record opens'], rows),
      el('p', {}, 'Without indexed copies the matrix would have two rows labelled Doctor and the lab’s ATTRIBUTE_REUSED invariant fires (Exhibit 2’s transform exists to prevent that).'),
    );
  }

  private async runAuthority(): Promise<void> {
    const auth = this.auth();
    const { element: m } = randomGT(rng, 'authority');
    const labels = ['User-Okafor', 'Week-49', 'Kind-Login'];
    const { ciphertext } = kpEncrypt(auth.pk, expandLabels(labels, 1), m, rng, `authority-${Date.now()}`);
    const minted: KpKey = kpKeygen(auth.msk, attr('User-Okafor', 'm1'), rng, `authority-${Date.now()}`).key;
    const out = kpDecrypt(ciphertext, minted);
    const ok = out.ok && gtEquals(out.recovered, m);
    clear(this.authorityHost);
    this.authorityHost.append(
      el('div', { class: 'stack-row' }, chip('kp-authority-reads', ok ? 'warn' : 'fail', ok ? 'The authority minted a key on the spot and read the entry' : 'The minted key did not open')),
      el('p', {}, 'Key escrow is built in: whoever holds the master key can issue a key for any policy, as Exhibit 6 shows for the ciphertext-policy side.'),
    );
  }
}

export function createKpLesson(): KpLesson {
  return new KpLesson();
}
