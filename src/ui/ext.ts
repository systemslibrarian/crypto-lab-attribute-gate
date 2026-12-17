/**
 * Small helpers shared by the three extension lessons (Exhibits 12-14).
 *
 * Retirement (template §4.1b): a result records the inputs it was computed
 * from; any later change to those inputs withdraws it with a visible note,
 * and re-selecting the same value is a no-op.
 */
import { clear, el, scroller, statusChip, type Child, type Tone } from './dom';

export function chip(id: string, tone: Tone, label: string): HTMLElement {
  const c = statusChip(tone, label);
  c.setAttribute('data-verdict', id);
  return c;
}

export function dataTable(caption: string, headers: readonly string[], rows: readonly (readonly Child[])[], attrs: Record<string, string> = {}): HTMLElement {
  const table = el(
    'table',
    { attrs },
    el('caption', { text: caption }),
    el('thead', {}, el('tr', {}, ...headers.map((h) => el('th', { text: h, attrs: { scope: 'col' } })))),
    el('tbody', {}, ...rows.map((r) => el('tr', {}, ...r.map((cell, i) => (i === 0 ? el('th', { attrs: { scope: 'row' } }, cell) : el('td', {}, cell)))))),
  );
  return scroller(caption, table);
}

export function short(hex: string, n = 12): string {
  return hex.length > 2 * n ? `${hex.slice(0, n)}…${hex.slice(-6)}` : hex;
}

/** Inputs -> snapshot string. */
export type Snapshot = () => string;

export class Retirable {
  private snapshotAtRun: string | null = null;

  constructor(
    private readonly host: HTMLElement,
    private readonly snapshot: Snapshot,
    private readonly what: string,
    private readonly buttonLabel: string,
  ) {}

  /** Call when a result is shown. */
  shown(): void {
    this.snapshotAtRun = this.snapshot();
  }

  /** Call from every input's change/input listener. */
  inputChanged(): void {
    if (this.snapshotAtRun === null) return;
    if (this.snapshot() === this.snapshotAtRun) return; // no-op guard
    this.snapshotAtRun = null;
    clear(this.host);
    this.host.appendChild(
      el(
        'p',
        { class: 'retired', attrs: { 'data-retired': 'true' } },
        statusChip('neutral', 'Retired'),
        ` ${this.what} changed after this result was computed, so it was withdrawn. Press “${this.buttonLabel}” to recompute.`,
      ),
    );
  }
}

export function failureText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
