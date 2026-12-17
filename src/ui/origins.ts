/**
 * Exhibit 13 — Where ABE came from: Sahai-Waters' Fuzzy IBE (2005) and
 * GPSW's access trees (2006), in the Type-3 placement described in
 * src/gpsw/gpsw.ts. The strawman is a deliberately broken mode, never the
 * default, and reads as ALARM when it opens.
 */
import { gtEquals, gtToHex, scalarToHex } from '../fame/bls';
import { randomGT, setup } from '../fame/fame';
import { secureRandom } from '../fame/rand';
import {
  GpswError,
  formatTree,
  fuzzyKeygen,
  gate,
  gpswDecrypt,
  gpswEncrypt,
  gpswKeygen,
  gpswPublicKeyCount,
  gpswSetup,
  interpolateAtZero,
  leaf,
  poolFuzzyKeys,
  strawmanKeygen,
  universeIndex,
  type GpswMaster,
  type GpswNode,
} from '../gpsw/gpsw';
import { button, clear, disclosure, el, liveRegion, section, select } from './dom';
import { chip, dataTable, failureText, Retirable, short } from './ext';

const rng = secureRandom;
const FEATURES = ['F1', 'F2', 'F3', 'F4', 'F5', 'F6', 'F7', 'F8'];
const UNIVERSE = [...FEATURES, 'Doctor', 'Cardio', 'ER', 'Night'];
const ENROLLED = ['F1', 'F2', 'F3', 'F4', 'F5', 'F6'];
/** Record attributes offered for the tree; Surgeon is outside the universe on purpose. */
const RECORD_ATTRS = ['Doctor', 'Cardio', 'ER', 'Night', 'F1', 'Surgeon'];

const TREES: { value: string; label: string; tree: () => GpswNode }[] = [
  { value: 'and', label: 'Doctor AND Cardio', tree: () => gate(2, [leaf('Doctor'), leaf('Cardio')]) },
  { value: 'nested', label: 'Night OR (Doctor AND 2-of-(Cardio, ER, F1))', tree: () => gate(1, [leaf('Night'), gate(2, [leaf('Doctor'), gate(2, [leaf('Cardio'), leaf('ER'), leaf('F1')])])]) },
  { value: 'reuse', label: '(Doctor AND Cardio) OR (Doctor AND ER): Doctor at two leaves', tree: () => gate(1, [gate(2, [leaf('Doctor'), leaf('Cardio')]), gate(2, [leaf('Doctor'), leaf('ER')])]) },
  { value: 'bad-index', label: 'Malformed: two children given index 3', tree: () => gate(2, [leaf('Doctor'), leaf('ER')], [3, 3]) },
  { value: 'bad-k', label: 'Malformed: a 3-of-2 gate', tree: () => gate(3, [leaf('Doctor'), leaf('ER')]) },
];

function checkboxes(prefix: string, legend: string, names: readonly string[], on: readonly string[], onChange: () => void): HTMLElement {
  return el(
    'fieldset',
    { class: 'field' },
    el('legend', { class: 'field-label', text: legend }),
    el(
      'div',
      { class: 'stack-row' },
      ...names.map((n) =>
        el(
          'label',
          {},
          el('input', { attrs: { type: 'checkbox', id: `${prefix}-${n}`, checked: on.includes(n) }, on: { change: onChange } }),
          ` ${n}`,
        ),
      ),
    ),
  );
}

function checked(prefix: string, names: readonly string[]): string[] {
  return names.filter((n) => (document.getElementById(`${prefix}-${n}`) as HTMLInputElement | null)?.checked);
}

export class OriginsLesson {
  readonly element: HTMLElement;
  private master: GpswMaster | null = null;
  private d = 4;
  private treeChoice = 'nested';
  private readonly strawHost = liveRegion('Strawman pooling result');
  private readonly realHost = liveRegion('Real-scheme pooling result');
  private readonly fuzzyHost = liveRegion('Fuzzy IBE result');
  private readonly treeHost = liveRegion('GPSW tree result');
  private readonly universeHost = liveRegion('Universe size result');
  private readonly fuzzyRetire: Retirable;
  private readonly treeRetire: Retirable;

  constructor() {
    for (const [h, n] of [
      [this.strawHost, 'origins-strawman'],
      [this.realHost, 'origins-real'],
      [this.fuzzyHost, 'origins-fuzzy'],
      [this.treeHost, 'origins-tree'],
      [this.universeHost, 'origins-universe'],
    ] as const) h.setAttribute('data-host', n);
    this.fuzzyRetire = new Retirable(this.fuzzyHost, () => `${this.d}|${checked('fz', FEATURES).join(',')}`, 'The reading or d', 'Match the reading');
    this.treeRetire = new Retirable(this.treeHost, () => `${this.treeChoice}|${checked('tr', RECORD_ATTRS).join(',')}`, 'The tree or the record', 'Issue the tree key and decrypt');

    const b = (label: string, id: string, run: () => Promise<void>, host: HTMLElement, primary = true) => {
      const x = button(label, () => void run().catch((e) => this.fail(host, e)), primary ? 'btn btn-primary' : 'btn');
      x.id = id;
      return x;
    };

    this.element = section(
      {
        id: 'origins',
        number: '13',
        title: 'Where ABE came from: Fuzzy IBE and access trees',
        lede:
          'Attribute-based encryption began as error-tolerant identity-based encryption: a fingerprint read twice is never quite the same, so a key should open a message when enough features match. The trick that made it safe is the same one FAME uses: every user gets fresh randomness, so two people cannot pool what they hold.',
      },
      el('h3', { text: 'First, the design that fails: one key per attribute' }),
      el(
        'p',
        {},
        'Sahai and Waters (§3) dismiss the obvious design: give each user a separate key for each attribute. Here every holder of F1 gets the same F1 component. Alice holds F1, F2, F5; Bob holds F3, F4, F6; the record needs 3 of F1–F4. Neither can open it alone.',
      ),
      el('div', { class: 'stack-row' }, b('Run the broken key-per-attribute design', 'origins-strawman-run', () => this.runStrawman(), this.strawHost, false)),
      this.strawHost,
      el('div', { class: 'stack-row' }, b('Try the same pooling against the real scheme', 'origins-real-run', () => this.runReal(), this.realHost)),
      this.realHost,
      el('h3', { text: 'Fuzzy IBE: d features must match' }),
      el('p', {}, `The enrolled identity is ${ENROLLED.join(', ')}. Tick the features of a fresh reading and choose d; the key is a random degree-(d − 1) polynomial with q(0) = y, one share per enrolled feature.`),
      el(
        'div',
        { class: 'stack-row' },
        checkboxes('fz', 'Features in the fresh reading', FEATURES, ['F1', 'F2', 'F3', 'F4', 'F7'], () => this.fuzzyRetire.inputChanged()),
        select(
          'Threshold d',
          [1, 2, 3, 4, 5, 6, 7].map((n) => ({ value: String(n), label: String(n) })),
          (v) => {
            this.d = Number(v);
            this.fuzzyRetire.inputChanged();
          },
          'fz-d',
          '4',
        ),
        b('Match the reading', 'origins-fuzzy-run', () => this.runFuzzy(), this.fuzzyHost),
      ),
      this.fuzzyHost,
      el('h3', { text: 'GPSW: one polynomial per gate' }),
      el('p', {}, 'Grow the single gate into a tree of threshold gates. Each gate gets its own polynomial, its constant term fixed by the parent’s polynomial at the gate’s index; leaves get key components.'),
      el(
        'div',
        { class: 'stack-row' },
        select('Key policy (tree)', TREES.map((t) => ({ value: t.value, label: t.label })), (v) => {
          this.treeChoice = v;
          this.treeRetire.inputChanged();
        }, 'tr-tree', 'nested'),
        checkboxes('tr', 'Record attributes (Surgeon is not in the universe)', RECORD_ATTRS, ['Doctor', 'ER', 'F1'], () => this.treeRetire.inputChanged()),
        b('Issue the tree key and decrypt', 'origins-tree-run', () => this.runTree(), this.treeHost),
      ),
      this.treeHost,
      el('h3', { text: 'Small universe' }),
      el('p', {}, 'GPSW and Fuzzy IBE as built here need every attribute fixed at setup, with one public group element each. FAME hashes attribute names to points instead.'),
      el('div', { class: 'stack-row' }, b('Count public keys as the universe grows', 'origins-universe-run', () => this.runUniverse(), this.universeHost, false)),
      this.universeHost,
      disclosure(
        'The group placement, and what it does not carry over',
        el('p', {}, 'T_i and E_i live in G1, key components D_x in G2, Y in GT: every ciphertext element meets only a key element in a pairing, so the split is clean. FAME’s authors benchmarked GPSW in this asymmetric form (FAME Appendix F), and ETSI TS 103 532 clause 4.2.4 standardises it in matrix form.'),
        el('p', {}, 'Both papers prove selective security in symmetric groups (Fuzzy Selective-ID under Decisional MBDH; GPSW’s Selective-Set model under DBDH). This lab does not carry either proof over to the Type-3 placement.'),
      ),
    );
  }

  async initialize(): Promise<void> {
    this.element.setAttribute('data-origins-ready', 'true');
  }

  private gm(): GpswMaster {
    this.master ??= gpswSetup(UNIVERSE, rng);
    return this.master;
  }

  private fail(host: HTMLElement, e: unknown): void {
    clear(host);
    const code = e instanceof GpswError ? e.code : 'UNEXPECTED';
    const node = el('p', { attrs: { role: 'alert', 'data-code': code } }, chip('origins-refused', 'neutral', 'Refused'), ` ${failureText(e)}`);
    host.appendChild(node);
  }

  private async runStrawman(): Promise<void> {
    const master = this.gm();
    const alice = strawmanKeygen(master, ['F1', 'F2', 'F5'], 3);
    const bob = strawmanKeygen(master, ['F3', 'F4', 'F6'], 3);
    const { element: m } = randomGT(rng, 'straw');
    const { ciphertext } = gpswEncrypt(master.pk, ['F1', 'F2', 'F3', 'F4'], m, rng, `straw-${Date.now()}`);
    const alone = [gpswDecrypt(ciphertext, alice.key).ok, gpswDecrypt(ciphertext, bob.key).ok];
    const pooled = gpswDecrypt(ciphertext, poolFuzzyKeys(master.pk, alice.key, bob.key, 3));
    const opened = pooled.ok && gtEquals(pooled.recovered, m);
    clear(this.strawHost);
    this.strawHost.append(
      el(
        'div',
        { class: opened ? 'alarm' : '', attrs: { 'data-strawman-opened': String(opened) } },
        chip('strawman', opened ? 'fail' : 'pass', opened ? 'ALARM: pooled per-attribute keys opened the record' : 'The pooled keys did not open'),
        el('p', {}, `Alice alone: ${alone[0] ? 'opened' : 'refused'}. Bob alone: ${alone[1] ? 'opened' : 'refused'}. Together they hold F1, F2, F3, F4 and every component lies on the same global polynomial, so any 3 interpolate to y. This mode is deliberately broken and is never the default.`),
      ),
    );
  }

  private async runReal(): Promise<void> {
    const master = this.gm();
    const stamp = Date.now();
    const alice = fuzzyKeygen(master, ['F1', 'F2', 'F5'], 3, rng, `alice-${stamp}`);
    const bob = fuzzyKeygen(master, ['F3', 'F4', 'F6'], 3, rng, `bob-${stamp}`);
    const { element: m } = randomGT(rng, 'real');
    const { ciphertext } = gpswEncrypt(master.pk, ['F1', 'F2', 'F3', 'F4'], m, rng, `real-${stamp}`);
    const pooled = gpswDecrypt(ciphertext, poolFuzzyKeys(master.pk, alice.key, bob.key, 3));
    const blocked = pooled.ok && !gtEquals(pooled.recovered, m);
    const ix = (a: string) => universeIndex(master.pk, a);
    const own = interpolateAtZero(['F1', 'F2', 'F5'].map((a, i) => ({ x: ix(a), y: alice.witness.share.get(`0.${i + 1}`)! })));
    const mixed = interpolateAtZero([
      { x: ix('F1'), y: alice.witness.share.get('0.1')! },
      { x: ix('F2'), y: alice.witness.share.get('0.2')! },
      { x: ix('F3'), y: bob.witness.share.get('0.1')! },
    ]);
    clear(this.realHost);
    this.realHost.append(
      el('div', { class: 'stack-row' }, chip('real-pool', blocked ? 'pass' : 'fail', blocked ? 'Blocked: the pooled shares lie on two different polynomials' : 'The pooled keys opened')),
      dataTable('Interpolating at 0 in the exponent (the page knows every share)', ['Shares used', 'Value at 0 (prefix)', 'Equals y?'], [
        ['Alice’s own F1, F2, F5', el('code', { attrs: { 'data-field': 'own-at-0' } }, short(scalarToHex(own))), own === master.y ? 'yes' : 'no'],
        ['Alice’s F1, F2 with Bob’s F3', el('code', { attrs: { 'data-field': 'mixed-at-0' } }, short(scalarToHex(mixed))), el('span', { attrs: { 'data-field': 'mixed-equals-y' } }, mixed === master.y ? 'yes' : 'no')],
      ]),
    );
  }

  private async runFuzzy(): Promise<void> {
    const master = this.gm();
    const reading = checked('fz', FEATURES);
    const stamp = Date.now();
    let issued: ReturnType<typeof fuzzyKeygen>;
    try {
      issued = fuzzyKeygen(master, ENROLLED, this.d, rng, `fz-${stamp}`);
    } catch (e) {
      this.fail(this.fuzzyHost, e);
      this.fuzzyRetire.shown();
      return;
    }
    const { key, witness } = issued;
    const { element: m } = randomGT(rng, 'fz');
    const { ciphertext } = gpswEncrypt(master.pk, reading, m, rng, `fz-${stamp}`);
    const overlap = ENROLLED.filter((a) => reading.includes(a));
    const out = gpswDecrypt(ciphertext, key);
    const ix = (a: string) => universeIndex(master.pk, a);
    const points = ENROLLED.map((a, i) => [String(ix(a)), a, el('code', {}, short(scalarToHex(witness.share.get(`0.${i + 1}`)!), 8))]);
    const parts: Node[] = [];
    if (out.ok && gtEquals(out.recovered, m)) {
      parts.push(el('div', { class: 'stack-row' }, chip('fuzzy', 'pass', `Opened: ${overlap.length} features overlap and d = ${this.d}`)));
      if (overlap.length > this.d) {
        const first = overlap.slice(0, this.d).map(ix);
        const second = overlap.slice(overlap.length - this.d).map(ix);
        const a = gpswDecrypt(ciphertext, key, () => first);
        const b = gpswDecrypt(ciphertext, key, () => second);
        if (a.ok && b.ok) {
          const same = gtEquals(a.Ys, b.Ys);
          parts.push(
            el('div', { class: 'stack-row' }, chip('fuzzy-subsets', same ? 'pass' : 'fail', same ? 'Two different d-subsets gave the identical GT value' : 'Subsets disagree')),
            dataTable('Two subsets of the overlap, interpolated separately', ['Subset (universe indexes)', 'Y^s (prefix)'], [
              [first.join(', '), el('code', { attrs: { 'data-field': 'subset-a' } }, short(gtToHex(a.Ys)))],
              [second.join(', '), el('code', { attrs: { 'data-field': 'subset-b' } }, short(gtToHex(b.Ys)))],
            ]),
          );
        }
      }
    } else {
      parts.push(el('div', { class: 'stack-row' }, chip('fuzzy', 'neutral', `Refused: ${overlap.length} features overlap but d = ${this.d}`)), el('p', {}, out.ok ? '' : out.detail));
    }
    parts.push(
      dataTable('The key’s polynomial, as points over Z_p (one share per enrolled feature, x = universe index)', ['x', 'Feature', 'q(x), first bytes'], points),
      el('p', { class: 'note' }, 'These are points in Z_p, not on a curve over the reals: any d of them determine q, and fewer say nothing about q(0).'),
    );
    clear(this.fuzzyHost);
    this.fuzzyHost.append(...parts);
    this.fuzzyRetire.shown();
  }

  private async runTree(): Promise<void> {
    const master = this.gm();
    const spec = TREES.find((t) => t.value === this.treeChoice)!;
    const tree = spec.tree();
    const record = checked('tr', RECORD_ATTRS);
    let issued: ReturnType<typeof gpswKeygen>;
    try {
      issued = gpswKeygen(master, tree, rng, `tree-${Date.now()}`);
    } catch (e) {
      this.fail(this.treeHost, e);
      this.treeRetire.shown();
      return;
    }
    const { element: m } = randomGT(rng, 'tree');
    let ciphertext: ReturnType<typeof gpswEncrypt>['ciphertext'];
    try {
      ciphertext = gpswEncrypt(master.pk, record, m, rng, `tree-${Date.now()}`).ciphertext;
    } catch (e) {
      this.fail(this.treeHost, e);
      this.treeRetire.shown();
      return;
    }
    const out = gpswDecrypt(ciphertext, issued.key);
    const ok = out.ok && gtEquals(out.recovered, m);
    const gates = [...issued.witness.polynomial.entries()].map(([path, coeffs]) => [path, `degree ${coeffs.length - 1}`, el('code', {}, short(scalarToHex(issued.witness.share.get(path)!), 8))]);
    clear(this.treeHost);
    this.treeHost.append(
      el('div', { class: 'stack-row' }, chip('tree', ok ? 'pass' : 'neutral', ok ? `Opened: {${record.join(', ')}} satisfies ${formatTree(tree)}` : `Refused: ${out.ok ? 'wrong value' : out.detail}`)),
      dataTable('One polynomial per gate (path from the root)', ['Gate', 'Polynomial', 'q_x(0), first bytes'], gates),
      el('p', { attrs: { 'data-field': 'leaf-count' } }, `${issued.key.leaves.length} leaf components in G2, ${issued.key.leaves.filter((l) => l.attribute === 'Doctor').length} of them for Doctor. GPSW needs no indexed copies: each leaf has its own share, and all of them pair with the one E_i for that attribute.`),
    );
    this.treeRetire.shown();
  }

  private async runUniverse(): Promise<void> {
    const rows = [4, 8, 16, 32].map((n) => {
      const g = gpswSetup(Array.from({ length: n }, (_, i) => `A${i + 1}`), rng);
      const c = gpswPublicKeyCount(g.pk);
      const f = setup(rng).pk;
      // Count FAME's public key from the object itself, by group.
      const fameValues = Object.values(f) as unknown[];
      const fameGt = fameValues.filter((v) => typeof v === 'object' && v !== null && !('toAffine' in v)).length;
      const fameG2 = fameValues.length - fameGt;
      return [String(n), el('span', { attrs: { 'data-field': `gpsw-pk-${n}` } }, `${c.g1} G1 + ${c.gt} GT`), el('span', { attrs: { 'data-field': `fame-pk-${n}` } }, `${fameG2} G2 + ${fameGt} GT`)];
    });
    clear(this.universeHost);
    this.universeHost.append(dataTable('Public-key elements, counted from objects built in this tab', ['Universe size', 'GPSW / Fuzzy IBE', 'FAME'], rows));
  }
}

export function createOriginsLesson(): OriginsLesson {
  return new OriginsLesson();
}
